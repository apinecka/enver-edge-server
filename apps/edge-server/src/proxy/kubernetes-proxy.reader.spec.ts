import { KubernetesTypes } from '@enver/domains/kubernetes/kubernetes.types'
import { EdgeProtocol } from '@enver/edge-protocol'

import { KubernetesProxyReader } from './kubernetes-proxy.reader'
import { ProxyCapacity } from './proxy-capacity'
import { ProxyErrorCounter } from './proxy-error-counter'

jest.mock('@enver/domains/kubernetes/kubernetes.service', () => ({ KubernetesService: class {} }))

const mockKubernetes = {
	isConfigured: jest.fn(),
	listProxyControllers: jest.fn(),
	readConfigMapData: jest.fn(),
	readControllerLogs: jest.fn(),
}

const NOW = new Date('2026-12-08T12:00:00.000Z')

const nginxController: KubernetesTypes.ProxyController = {
	kind: 'ingress-nginx', namespace: 'ingress-nginx', name: 'ingress-nginx-controller', workload: 'Deployment',
	image: 'registry.k8s.io/ingress-nginx/controller:v1.9.4@sha256:abcdef', args: ['/nginx-ingress-controller', '--configmap=$(POD_NAMESPACE)/ingress-nginx-controller'],
	containerName: 'controller', podSelector: 'app.kubernetes.io/name=ingress-nginx',
}
const traefikController: KubernetesTypes.ProxyController = {
	kind: 'traefik', namespace: 'kube-system', name: 'traefik', workload: 'Deployment',
	image: 'rancher/mirrored-library-traefik:2.10.5', args: [], containerName: 'traefik', podSelector: 'app.kubernetes.io/name=traefik',
}

describe('KubernetesProxyReader', () => {
	let reader: KubernetesProxyReader

	beforeEach(() => {
		jest.clearAllMocks()
		mockKubernetes.listProxyControllers.mockResolvedValue({ controllers: [nginxController, traefikController], unreadable: [] })
		mockKubernetes.readConfigMapData.mockResolvedValue({ 'max-worker-connections': '32768', 'worker-processes': '4', 'max-worker-open-files': '65536', 'use-http2': 'false' })
		mockKubernetes.readControllerLogs.mockResolvedValue([])
		reader = new KubernetesProxyReader(mockKubernetes as never, new ProxyErrorCounter(), new ProxyCapacity())
	})

	it('describes ingress-nginx from its ConfigMap and Traefik from its image', async () => {
		const { proxies, unreadable } = await reader.read(new Map(), NOW)

		expect(unreadable).toEqual([])
		expect(mockKubernetes.readConfigMapData).toHaveBeenCalledWith('ingress-nginx', 'ingress-nginx-controller')
		expect(proxies).toEqual([
			expect.objectContaining({
				key: 'k8s:ingress-nginx/ingress-nginx-controller', kind: EdgeProtocol.ProxyKind.ingressNginx, source: 'kubernetes', version: 'v1.9.4',
				workerProcesses: 4, workerConnections: 32768, workerRlimitNofile: 65536, fdLimit: null, capacity: 4 * 32768,
				http2: { enabled: false, servers: [] },
			}),
			expect.objectContaining({
				key: 'k8s:kube-system/traefik', kind: EdgeProtocol.ProxyKind.traefik, version: '2.10.5',
				workerProcesses: null, capacity: null, http2: { enabled: true, servers: [] },
			}),
		])
	})

	it('falls back to ingress-nginx\'s defaults when the ConfigMap has none of the keys or doesn\'t exist', async () => {
		mockKubernetes.readConfigMapData.mockRejectedValue(new KubernetesTypes.ResourceNotFoundError())
		const { proxies } = await reader.read(new Map(), NOW)
		expect(proxies[0]).toEqual(expect.objectContaining({ workerConnections: 16384, workerRlimitNofile: null, http2: { enabled: true, servers: [] }, unreadableFiles: [] }))
	})

	it('reports a refused ConfigMap and pod log as unreadable and carries on', async () => {
		mockKubernetes.readConfigMapData.mockRejectedValue(new KubernetesTypes.ResourceForbiddenError())
		mockKubernetes.readControllerLogs.mockRejectedValue(new KubernetesTypes.ResourceForbiddenError())

		const { proxies } = await reader.read(new Map(), NOW)

		expect(proxies[0]).toEqual(expect.objectContaining({ workerConnections: null, capacity: null, errors: null, unreadableFiles: ['k8s:configmaps', 'k8s:pods/log'] }))
		expect(proxies[1]).toEqual(expect.objectContaining({ errors: null, unreadableFiles: ['k8s:pods/log'] }))
	})

	it('passes along what the listing could not read', async () => {
		mockKubernetes.listProxyControllers.mockResolvedValue({ controllers: [], unreadable: ['k8s:daemonsets'] })
		await expect(reader.read(new Map(), NOW)).resolves.toEqual({ proxies: [], unreadable: ['k8s:daemonsets'] })
	})

	describe('errors in the pod logs', () => {
		const log = (...lines: string[]) => ({ lines, truncated: false })
		const emfile = (at: string) => `${at} 2026/12/08 11:00:00 [crit] 30#30: *1 accept4() failed (24: Too many open files)`

		it('reads the last 24 hours without a cursor and counts only the three kinds', async () => {
			mockKubernetes.readControllerLogs.mockResolvedValueOnce([log(
				emfile('2026-12-08T11:00:00.123456789Z'),
				'2026-12-08T11:05:00.000000000Z 2026/12/08 11:05:00 [alert] 30#30: 16384 worker_connections are not enough',
				'2026-12-08T11:06:00.000000000Z 192.0.2.9 - - "GET / HTTP/1.1" 200',
				emfile('2026-12-06T11:00:00.000000000Z'),
			)])

			const { proxies } = await reader.read(new Map(), NOW)

			expect(mockKubernetes.readControllerLogs).toHaveBeenCalledWith(nginxController, 24 * 3600 + 1)
			expect(proxies[0].errors).toEqual({
				cursor: 'k8s-log:2026-12-08T12:00:00.000Z',
				windowStart: '2026-12-07T12:00:00.000Z',
				tooManyOpenFiles: 1, fileTableOverflow: 0, workerConnectionsExhausted: 1,
				firstAt: '2026-12-08T11:00:00.123Z', lastAt: '2026-12-08T11:05:00.000Z', truncated: false,
			})
		})

		it('reads from the cursor on, counts Traefik\'s own wording, and ignores lines before it', async () => {
			mockKubernetes.readControllerLogs.mockImplementation((controller: KubernetesTypes.ProxyController) => Promise.resolve(controller.kind === 'traefik'
				? [log(
					'2026-12-08T11:30:00.000000000Z time="2026-12-08T11:30:00Z" level=error msg="accept tcp [::]:443: accept4: too many open files"',
					'2026-12-08T10:30:00.000000000Z level=error msg="accept4: too many open files"',
				)]
				: []))

			const { proxies } = await reader.read(new Map([['k8s:kube-system/traefik', 'k8s-log:2026-12-08T11:00:00.000Z']]), NOW)

			expect(mockKubernetes.readControllerLogs).toHaveBeenCalledWith(traefikController, 3601)
			expect(proxies[1].errors).toEqual(expect.objectContaining({ tooManyOpenFiles: 1, windowStart: null }))
		})

		it('ignores a cursor that doesn\'t fit its pattern', async () => {
			await reader.read(new Map([['k8s:kube-system/traefik', 'nginx-log:1:2']]), NOW)
			expect(mockKubernetes.readControllerLogs).toHaveBeenCalledWith(traefikController, 24 * 3600 + 1)
		})

		it('continues where a truncated pod log stopped', async () => {
			mockKubernetes.readControllerLogs.mockResolvedValueOnce([{ lines: [emfile('2026-12-08T09:00:00.000000000Z'), emfile('2026-12-08T09:10:00.000000000Z')], truncated: true }])
			const { proxies } = await reader.read(new Map(), NOW)
			expect(proxies[0].errors).toEqual(expect.objectContaining({ truncated: true, cursor: 'k8s-log:2026-12-08T09:10:00.000Z', tooManyOpenFiles: 2 }))
		})
	})

	it('gives ingress-nginx\'s settings for the metrics, null when the ConfigMap is refused', async () => {
		await expect(reader.ingressNginxSettings()).resolves.toEqual({ workerProcesses: 4, workerConnections: 32768, workerRlimitNofile: 65536, http2: false })
		mockKubernetes.readConfigMapData.mockRejectedValue(new KubernetesTypes.ResourceForbiddenError())
		await expect(reader.ingressNginxSettings()).resolves.toBeNull()
	})
})
