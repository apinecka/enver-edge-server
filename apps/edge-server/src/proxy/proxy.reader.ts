import { EdgeProtocol, SecurityAudit } from '@enver/edge-protocol'
import { Injectable } from '@nestjs/common'

import { CommandRunner } from '../security-audit/command-runner'
import { SecurityAuditTypes } from '../security-audit/security-audit.types'
import { KubernetesProxyReader } from './kubernetes-proxy.reader'
import { NginxConfigParser } from './nginx-config.parser'
import { NginxLogReader } from './nginx-log.reader'
import { ProcReader } from './proc.reader'
import { ProxyTypes } from './proxy.types'
import { ProxyCapacity } from './proxy-capacity'

/** The security audit's `proxy` section: the reverse proxies' config, limits, HTTP/2 and the errors that
 *  mean they ran out of descriptors. Host nginx comes from `/proc` and `/etc/nginx`, ingress-nginx and
 *  Traefik from the cluster when the agent has a Kubernetes connection. */
@Injectable()
export class ProxyReader {
	constructor(
		private readonly proc: ProcReader,
		private readonly nginxConfig: NginxConfigParser,
		private readonly nginxLog: NginxLogReader,
		private readonly kubernetes: KubernetesProxyReader,
		private readonly runner: CommandRunner,
		private readonly capacity: ProxyCapacity,
	) {}

	async read(cursors: Map<string, string>, now: Date): Promise<SecurityAudit.ProxySection> {
		const kernel = await this.proc.kernel()
		const groups = await this.proc.discover()
		const proxies: SecurityAudit.ProxyInfo[] = []

		const host = groups.find((g) => g.kind === EdgeProtocol.ProxyKind.nginx && g.scope === EdgeProtocol.ProxyScope.host)
		if (host) proxies.push(await this.hostNginx(host, cursors.get(ProxyTypes.HOST_NGINX_KEY) ?? null, now))

		if (this.kubernetes.isConfigured()) {
			const { found, unreadable } = await this.cluster(groups, cursors, now)
			if (found.length) {
				proxies.push(...found.map((p) => ({ ...p, unreadableFiles: [...new Set([...p.unreadableFiles, ...unreadable])] })))
			} else if (proxies.length) {
				proxies[0].unreadableFiles = [...new Set([...proxies[0].unreadableFiles, ...unreadable])]
			} else if (unreadable.length) {
				throw new SecurityAuditTypes.SectionUnavailableError(`The cluster's controllers can't be read: ${unreadable.join(', ')}`)
			}
		}
		return { kernel, proxies: proxies.slice(0, SecurityAudit.LIMITS.proxies) }
	}

	private async hostNginx(group: ProxyTypes.ProxyGroup, cursor: string | null, now: Date): Promise<SecurityAudit.ProxyInfo> {
		const configPath = group.configPath ?? ProxyTypes.NGINX_CONF
		const config = await this.nginxConfig.read(configPath)
		const unreadable = [...config?.unreadableFiles ?? []]
		if (!config && !unreadable.includes(configPath)) unreadable.push(configPath)

		const logPath = config?.errorLogs[0] ?? ProxyTypes.NGINX_DEFAULT_ERROR_LOG
		let errors: SecurityAudit.ProxyErrors | null = null
		try {
			errors = await this.nginxLog.read(logPath, cursor, now)
		} catch {
			unreadable.push(logPath)
		}
		return {
			key: ProxyTypes.HOST_NGINX_KEY,
			kind: EdgeProtocol.ProxyKind.nginx,
			source: 'host',
			version: await this.nginxVersion(),
			workerProcesses: config?.workerProcesses ?? null,
			workerConnections: config?.workerConnections ?? null,
			workerRlimitNofile: config?.workerRlimitNofile ?? null,
			fdLimit: group.fdLimit,
			capacity: config ? this.capacity.nginx(config.workerProcesses, config.workerConnections, group.fdLimit) : null,
			http2: { enabled: null, servers: config?.servers.slice(0, SecurityAudit.LIMITS.proxyServers) ?? [] },
			errors,
			unreadableFiles: unreadable,
		}
	}

	/** The controllers of the cluster; the agent's own view of their processes fills in the descriptor limit
	 *  when it runs on the node and there is one controller of the kind. */
	private async cluster(groups: ProxyTypes.ProxyGroup[], cursors: Map<string, string>, now: Date): Promise<{ found: SecurityAudit.ProxyInfo[]; unreadable: string[] }> {
		let result: Awaited<ReturnType<KubernetesProxyReader['read']>>
		try {
			result = await this.kubernetes.read(cursors, now)
		} catch {
			return { found: [], unreadable: ['k8s:unreachable'] }
		}
		const found = result.proxies.map((proxy) => {
			const same = result.proxies.filter((p) => p.kind === proxy.kind)
			const local = groups.filter((g) => g.kind === proxy.kind && g.scope === EdgeProtocol.ProxyScope.pod)
			if (same.length !== 1 || local.length !== 1 || local[0].fdLimit === null) return proxy
			const fdLimit = local[0].fdLimit
			return {
				...proxy,
				fdLimit,
				capacity: proxy.kind === EdgeProtocol.ProxyKind.traefik ? this.capacity.traefik(fdLimit) : this.capacity.nginx(proxy.workerProcesses, proxy.workerConnections, fdLimit),
			}
		})
		return { found, unreadable: result.unreadable }
	}

	/** `nginx -v` prints `nginx version: nginx/1.22.1` to stderr. */
	private async nginxVersion(): Promise<string | null> {
		try {
			const { stdout, stderr } = await this.runner.run(SecurityAuditTypes.Program.nginx, ['-v'])
			return /nginx\/([\w.+~-]+)/.exec(`${stderr}\n${stdout}`)?.[1] ?? null
		} catch {
			return null
		}
	}
}
