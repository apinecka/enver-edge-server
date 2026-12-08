import { KubernetesService } from '@enver/domains/kubernetes/kubernetes.service'
import { KubernetesTypes } from '@enver/domains/kubernetes/kubernetes.types'
import { EdgeProtocol, SecurityAudit } from '@enver/edge-protocol'
import { Injectable } from '@nestjs/common'
import * as os from 'os'

import { ProxyTypes } from './proxy.types'
import { ProxyCapacity } from './proxy-capacity'
import { ProxyErrorCounter } from './proxy-error-counter'

/** The cluster's ingress controllers through the agent's Kubernetes connection: Traefik and
 *  ingress-nginx, with ingress-nginx's ConfigMap and the errors in the controllers' pod logs. What the
 *  account may not read (RBAC) is named in `unreadableFiles` as `k8s:<resource>`, never failing the rest. */
@Injectable()
export class KubernetesProxyReader {
	constructor(
		private readonly kubernetes: KubernetesService,
		private readonly counter: ProxyErrorCounter,
		private readonly capacity: ProxyCapacity,
	) {}

	isConfigured(): boolean {
		return this.kubernetes.isConfigured()
	}

	/** Controllers the agent could read about; `unreadable` names resources the account may not list. */
	async read(cursors: Map<string, string>, now: Date): Promise<{ proxies: SecurityAudit.ProxyInfo[]; unreadable: string[] }> {
		return this.withTimeout(this.readControllers(cursors, now))
	}

	private async readControllers(cursors: Map<string, string>, now: Date): Promise<{ proxies: SecurityAudit.ProxyInfo[]; unreadable: string[] }> {
		const { controllers, unreadable } = await this.kubernetes.listProxyControllers()
		const proxies: SecurityAudit.ProxyInfo[] = []
		for (const controller of controllers.slice(0, SecurityAudit.LIMITS.proxies)) {
			proxies.push(await this.describe(controller, cursors.get(this.key(controller)) ?? null, now))
		}
		return { proxies, unreadable }
	}

	/** ingress-nginx's effective settings, for the capacity the metrics report; null without one or when unreadable. */
	async ingressNginxSettings(): Promise<ProxyTypes.IngressNginxSettings | null> {
		return this.withTimeout(this.readIngressNginxSettings())
	}

	private async readIngressNginxSettings(): Promise<ProxyTypes.IngressNginxSettings | null> {
		const { controllers } = await this.kubernetes.listProxyControllers()
		const controller = controllers.find((c) => c.kind === 'ingress-nginx')
		if (!controller) return null
		const { settings, unreadable } = await this.ingressNginx(controller)
		return unreadable.length ? null : settings
	}

	private key(controller: KubernetesTypes.ProxyController): string {
		return `k8s:${controller.namespace}/${controller.name}`
	}

	private async describe(controller: KubernetesTypes.ProxyController, cursor: string | null, now: Date): Promise<SecurityAudit.ProxyInfo> {
		const unreadable: string[] = []
		const ingress = controller.kind === 'ingress-nginx'
		const configured = ingress ? await this.ingressNginx(controller) : null
		unreadable.push(...configured?.unreadable ?? [])
		const settings = configured?.settings ?? null
		const errors = await this.errors(controller, cursor, now, unreadable)
		return {
			key: this.key(controller),
			kind: ingress ? EdgeProtocol.ProxyKind.ingressNginx : EdgeProtocol.ProxyKind.traefik,
			source: 'kubernetes',
			version: this.version(controller.image),
			workerProcesses: settings?.workerProcesses ?? null,
			workerConnections: settings?.workerConnections ?? null,
			workerRlimitNofile: settings?.workerRlimitNofile ?? null,
			fdLimit: null,
			capacity: settings ? this.capacity.nginx(settings.workerProcesses, settings.workerConnections, settings.workerRlimitNofile) : null,
			http2: { enabled: ingress ? settings?.http2 ?? null : true, servers: [] },
			errors,
			unreadableFiles: unreadable,
		}
	}

	private async ingressNginx(controller: KubernetesTypes.ProxyController): Promise<{ settings: ProxyTypes.IngressNginxSettings | null; unreadable: string[] }> {
		const name = this.configMapName(controller)
		let data: Record<string, string> = {}
		if (name) {
			try {
				data = await this.kubernetes.readConfigMapData(name.namespace, name.name)
			} catch (err) {
				if (err instanceof KubernetesTypes.ResourceForbiddenError) return { settings: null, unreadable: ['k8s:configmaps'] }
				if (!(err instanceof KubernetesTypes.ResourceNotFoundError)) throw err
			}
		}
		const toInt = (value: string | undefined): number | null => value !== undefined && /^\d+$/.test(value.trim()) ? Number(value.trim()) : null
		const processes = toInt(data['worker-processes'])
		const openFiles = toInt(data['max-worker-open-files'])
		return {
			settings: {
				workerProcesses: processes !== null && processes > 0 ? processes : os.cpus().length,
				workerConnections: toInt(data['max-worker-connections']) || ProxyTypes.INGRESS_NGINX_DEFAULT_WORKER_CONNECTIONS,
				workerRlimitNofile: openFiles !== null && openFiles > 0 ? openFiles : null,
				http2: data['use-http2']?.trim().toLowerCase() !== 'false',
			},
			unreadable: [],
		}
	}

	/** `--configmap=<namespace>/<name>`, where the namespace is often the literal `$(POD_NAMESPACE)`. */
	private configMapName(controller: KubernetesTypes.ProxyController): { namespace: string; name: string } | null {
		const arg = controller.args.find((a) => a.startsWith('--configmap='))?.slice('--configmap='.length)
		if (!arg) return null
		const [first, second] = arg.split('/')
		const namespace = second === undefined ? controller.namespace : first.replace('$(POD_NAMESPACE)', controller.namespace)
		const name = second ?? first
		return name ? { namespace, name } : null
	}

	/** The tag of the controller's image, `v1.9.4` of `registry.k8s.io/ingress-nginx/controller:v1.9.4@sha256:...`. */
	private version(image: string | null): string | null {
		if (!image) return null
		const last = image.split('@')[0].split('/').at(-1) ?? ''
		const tag = last.includes(':') ? last.split(':')[1] : null
		return tag || null
	}

	private async errors(controller: KubernetesTypes.ProxyController, cursor: string | null, now: Date, unreadable: string[]): Promise<SecurityAudit.ProxyErrors | null> {
		const valid = cursor && SecurityAudit.K8S_LOG_CURSOR_REGEX.test(cursor) ? new Date(cursor.slice('k8s-log:'.length)) : null
		const since = valid && !Number.isNaN(valid.getTime()) ? valid : null
		const from = since ?? new Date(now.getTime() - ProxyTypes.K8S_INITIAL_WINDOW_HOURS * 3_600_000)
		const sinceSeconds = Math.min(ProxyTypes.K8S_MAX_SINCE_SECONDS, Math.max(1, Math.ceil((now.getTime() - from.getTime()) / 1000) + 1))
		let logs: KubernetesTypes.PodLog[]
		try {
			logs = await this.kubernetes.readControllerLogs(controller, sinceSeconds)
		} catch (err) {
			if (err instanceof KubernetesTypes.ResourceForbiddenError) unreadable.push('k8s:pods/log')
			else if (!(err instanceof KubernetesTypes.ResourceNotFoundError)) throw err
			return null
		}

		const lines = logs.flatMap((log) => log.lines)
		const counts = this.counter.count(lines, (line) => this.counter.k8sTime(line), from.getTime())
		const truncatedAt = logs.filter((log) => log.truncated).map((log) => this.lastTime(log.lines)).filter((at): at is number => at !== null)
		const next = truncatedAt.length ? new Date(Math.min(...truncatedAt)) : now
		return {
			cursor: `k8s-log:${next.toISOString()}`,
			windowStart: since ? null : from.toISOString(),
			tooManyOpenFiles: counts.tooManyOpenFiles,
			fileTableOverflow: counts.fileTableOverflow,
			workerConnectionsExhausted: counts.workerConnectionsExhausted,
			firstAt: counts.firstAt === null ? null : new Date(counts.firstAt).toISOString(),
			lastAt: counts.lastAt === null ? null : new Date(counts.lastAt).toISOString(),
			truncated: truncatedAt.length > 0,
		}
	}

	private lastTime(lines: string[]): number | null {
		for (let i = lines.length - 1; i >= 0; i--) {
			const at = this.counter.k8sTime(lines[i])
			if (at !== null) return at
		}
		return null
	}

	private withTimeout<T>(promise: Promise<T>): Promise<T> {
		return new Promise<T>((resolve, reject) => {
			const timer = setTimeout(() => reject(new Error('The cluster did not answer in time')), ProxyTypes.K8S_TIMEOUT_MS)
			promise.then(resolve, reject).finally(() => clearTimeout(timer))
		})
	}
}
