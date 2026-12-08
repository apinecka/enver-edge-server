import { EdgeProtocol, SecurityAudit } from '@enver/edge-protocol'
import { Injectable } from '@nestjs/common'

import { HostFs } from '../security-audit/host-fs'
import { KubernetesProxyReader } from './kubernetes-proxy.reader'
import { NginxConfigParser } from './nginx-config.parser'
import { ProcReader } from './proc.reader'
import { ProxyTypes } from './proxy.types'
import { ProxyCapacity } from './proxy-capacity'

/** The free per-minute numbers of `metrics.report`: file handles and, per proxy, its capacity, the
 *  connections it holds and the growth of its listen-queue overflows and drops. Never throws, and reads
 *  only a few small `/proc` files; the nginx config and ingress-nginx's ConfigMap are cached. */
@Injectable()
export class ConnectionsSampler {
	private counters = new Map<string, ProxyTypes.ListenCounters>()
	private hostConfig: { path: string; checkedAt: number; value: ProxyTypes.NginxConfig | null } | null = null
	private ingressSettings: { readAt: number; value: ProxyTypes.IngressNginxSettings | null } | null = null

	constructor(
		private readonly fs: HostFs,
		private readonly proc: ProcReader,
		private readonly nginxConfig: NginxConfigParser,
		private readonly kubernetes: KubernetesProxyReader,
		private readonly capacity: ProxyCapacity,
	) {}

	async sample(now = Date.now()): Promise<EdgeProtocol.ConnectionsSample | null> {
		if (process.platform !== 'linux') return null
		try {
			const fileHandles = await this.proc.fileHandles()
			const groups = await this.proc.discover().catch((): ProxyTypes.ProxyGroup[] | null => null)
			if (groups === null) return fileHandles ? { fileHandles, proxies: [] } : null
			return { fileHandles, proxies: await this.proxies(groups, now) }
		} catch {
			return null
		}
	}

	private async proxies(groups: ProxyTypes.ProxyGroup[], now: number): Promise<EdgeProtocol.ProxySample[]> {
		const seen = new Set<string>()
		const parts = new Map<string, Array<{ group: ProxyTypes.ProxyGroup; active: number | null; overflows: number | null; drops: number | null; capacity: number | null }>>()
		for (const group of groups) {
			const [sockets, counters] = await Promise.all([this.proc.sockets(group.pid), this.proc.listenCounters(group.pid)])
			const ports = await this.ports(group, sockets, now)
			const delta = this.delta(group.key, counters, seen)
			const active = sockets ? [...ports].reduce((sum, port) => sum + (sockets.established.get(port) ?? 0), 0) : null
			const key = `${group.kind}|${group.scope}`
			parts.set(key, [...parts.get(key) ?? [], { group, active, overflows: delta?.overflows ?? null, drops: delta?.drops ?? null, capacity: await this.capacityOf(group, now) }])
		}
		this.counters = new Map([...this.counters].filter(([key]) => seen.has(key)))

		return [...parts.values()].slice(0, SecurityAudit.LIMITS.proxies).map((members) => {
			const known = (values: Array<number | null>): number | null => {
				const present = values.filter((v): v is number => v !== null)
				return present.length ? present.reduce((a, b) => a + b, 0) : null
			}
			const limits = members.map((m) => m.group.fdLimit).filter((limit): limit is number => limit !== null)
			const capacities = members.map((m) => m.capacity)
			return {
				kind: members[0].group.kind,
				scope: members[0].group.scope,
				processes: members.reduce((sum, m) => sum + m.group.workers, 0),
				fdLimit: limits.length ? Math.min(...limits) : null,
				capacity: capacities.every((c) => c !== null) ? capacities.reduce<number>((a, b) => a + (b ?? 0), 0) : null,
				activeConnections: known(members.map((m) => m.active)),
				listenOverflows: known(members.map((m) => m.overflows)),
				listenDrops: known(members.map((m) => m.drops)),
			}
		})
	}

	/** Host nginx counts the ports its config listens on, the rest everything listening in their namespace. */
	private async ports(group: ProxyTypes.ProxyGroup, sockets: ProxyTypes.TcpSockets | null, now: number): Promise<Set<number>> {
		if (group.kind === EdgeProtocol.ProxyKind.nginx && group.scope === EdgeProtocol.ProxyScope.host) {
			const config = await this.nginxConfigOf(group, now)
			return new Set(config?.listenPorts ?? ProxyTypes.NGINX_DEFAULT_PORTS)
		}
		return sockets?.listening ?? new Set()
	}

	private async capacityOf(group: ProxyTypes.ProxyGroup, now: number): Promise<number | null> {
		if (group.kind === EdgeProtocol.ProxyKind.traefik) return this.capacity.traefik(group.fdLimit)
		if (group.kind === EdgeProtocol.ProxyKind.ingressNginx) {
			const settings = await this.ingressNginxSettings(now)
			return settings ? this.capacity.nginx(settings.workerProcesses, settings.workerConnections, group.fdLimit ?? settings.workerRlimitNofile) : null
		}
		if (group.scope !== EdgeProtocol.ProxyScope.host) return null
		const config = await this.nginxConfigOf(group, now)
		return config ? this.capacity.nginx(config.workerProcesses, config.workerConnections, group.fdLimit) : null
	}

	/** The counters are cumulative since the namespace was created: the first sample and a decrease give null. */
	private delta(key: string, current: ProxyTypes.ListenCounters | null, seen: Set<string>): ProxyTypes.ListenCounters | null {
		if (!current) return null
		seen.add(key)
		const previous = this.counters.get(key)
		this.counters.set(key, current)
		if (!previous || current.overflows < previous.overflows || current.drops < previous.drops) return null
		return { overflows: current.overflows - previous.overflows, drops: current.drops - previous.drops }
	}

	/** Checked at most every `NGINX_CONFIG_RECHECK_MS`, and parsed again only when a file's mtime changed. */
	private async nginxConfigOf(group: ProxyTypes.ProxyGroup, now: number): Promise<ProxyTypes.NginxConfig | null> {
		const path = group.configPath ?? ProxyTypes.NGINX_CONF
		const cached = this.hostConfig
		if (cached && cached.path === path && now - cached.checkedAt < ProxyTypes.NGINX_CONFIG_RECHECK_MS) return cached.value
		if (cached && cached.path === path && cached.value && !(await this.changed(cached.value))) {
			cached.checkedAt = now
			return cached.value
		}
		const value = await this.nginxConfig.read(path).catch((): ProxyTypes.NginxConfig | null => null)
		this.hostConfig = { path, checkedAt: now, value }
		return value
	}

	private async changed(config: ProxyTypes.NginxConfig): Promise<boolean> {
		for (const file of config.files) {
			if ((await this.fs.statIfPossible(file.path))?.mtimeMs !== file.mtimeMs) return true
		}
		return false
	}

	private async ingressNginxSettings(now: number): Promise<ProxyTypes.IngressNginxSettings | null> {
		if (this.ingressSettings && now - this.ingressSettings.readAt < ProxyTypes.K8S_SETTINGS_REFRESH_MS) return this.ingressSettings.value
		const value = this.kubernetes.isConfigured() ? await this.kubernetes.ingressNginxSettings().catch((): ProxyTypes.IngressNginxSettings | null => null) : null
		this.ingressSettings = { readAt: now, value }
		return value
	}
}
