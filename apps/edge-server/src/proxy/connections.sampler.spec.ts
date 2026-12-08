import { EdgeProtocol } from '@enver/edge-protocol'
import { mkdir, mkdtemp, rm, utimes, writeFile } from 'fs/promises'
import { tmpdir } from 'os'
import { dirname, join } from 'path'

import { HostFs } from '../security-audit/host-fs'
import { ConnectionsSampler } from './connections.sampler'
import { NginxConfigParser } from './nginx-config.parser'
import { ProcReader } from './proc.reader'
import { ProxyCapacity } from './proxy-capacity'

jest.mock('@enver/domains/kubernetes/kubernetes.service', () => ({ KubernetesService: class {} }))

const mockKubernetes = { isConfigured: jest.fn(), ingressNginxSettings: jest.fn() }

const netstat = (overflows: number, drops: number) => `TcpExt: ListenOverflows ListenDrops\nTcpExt: ${overflows} ${drops}\n`
const row = (index: number, local: string, state: string) => `   ${index}: 00000000:${local} 010071CB:C738 ${state} 00000000:00000000 00:00000000 00000000     0        0 ${index} 1\n`

describe('ConnectionsSampler', () => {
	let root: string
	let sampler: ConnectionsSampler
	const platform = Object.getOwnPropertyDescriptor(process, 'platform')

	async function file(path: string, content: string) {
		await mkdir(join(root, dirname(path)), { recursive: true })
		await writeFile(join(root, path), content)
	}

	async function hostNginx(config = 'worker_processes 2; events { worker_connections 1000; } http { server { listen 8443 ssl; } }') {
		await file('proc/sys/fs/file-nr', '1200\t0\t800000\n')
		await file('proc/10/comm', 'nginx\n')
		await file('proc/10/cmdline', 'nginx: master process /usr/sbin/nginx')
		await file('proc/10/cgroup', '0::/system.slice/nginx.service\n')
		await file('proc/11/comm', 'nginx\n')
		await file('proc/11/cmdline', 'nginx: worker process')
		await file('proc/11/cgroup', '0::/system.slice/nginx.service\n')
		await file('proc/11/limits', 'Max open files            4096                 4096                 files\n')
		await file('proc/10/net/netstat', netstat(0, 0))
		await file('proc/10/net/tcp', row(0, '01BB', '0A') + row(1, '01BB', '01') + row(2, '01BB', '01') + row(3, '20FB', '01') + row(4, '0050', '01') + row(5, '8000', '01'))
		await file('etc/nginx/nginx.conf', config)
	}

	beforeEach(() => {
		jest.clearAllMocks()
		mockKubernetes.isConfigured.mockReturnValue(false)
	})

	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'enver-sampler-'))
		const fs = new HostFs(root)
		sampler = new ConnectionsSampler(fs, new ProcReader(fs), new NginxConfigParser(fs), mockKubernetes as never, new ProxyCapacity())
	})
	afterEach(async () => {
		Object.defineProperty(process, 'platform', platform)
		await rm(root, { recursive: true, force: true })
	})

	it('reports the file handles, and the capacity and active connections of host nginx', async () => {
		await hostNginx()

		const sample = await sampler.sample(0)

		expect(sample).toEqual({
			fileHandles: { allocated: 1200, max: 800000 },
			proxies: [{
				kind: EdgeProtocol.ProxyKind.nginx, scope: EdgeProtocol.ProxyScope.host, processes: 1, fdLimit: 4096,
				capacity: 2000, activeConnections: 4, listenOverflows: null, listenDrops: null,
			}],
		})
	})

	it('reports the growth of ListenOverflows and ListenDrops between samples, null after the first and after a reset', async () => {
		await hostNginx()
		await sampler.sample(0)

		await file('proc/10/net/netstat', netstat(5, 7))
		expect((await sampler.sample(60_000))?.proxies[0]).toEqual(expect.objectContaining({ listenOverflows: 5, listenDrops: 7 }))

		await file('proc/10/net/netstat', netstat(5, 9))
		expect((await sampler.sample(120_000))?.proxies[0]).toEqual(expect.objectContaining({ listenOverflows: 0, listenDrops: 2 }))

		await file('proc/10/net/netstat', netstat(1, 1))
		expect((await sampler.sample(180_000))?.proxies[0]).toEqual(expect.objectContaining({ listenOverflows: null, listenDrops: null }))
		await file('proc/10/net/netstat', netstat(3, 1))
		expect((await sampler.sample(240_000))?.proxies[0]).toEqual(expect.objectContaining({ listenOverflows: 2, listenDrops: 0 }))
	})

	it('forgets a namespace that disappeared, so its next sample is a first one', async () => {
		await hostNginx()
		await sampler.sample(0)
		await rm(join(root, 'proc/10/net/netstat'))
		await sampler.sample(60_000)
		await file('proc/10/net/netstat', netstat(9, 9))
		expect((await sampler.sample(120_000))?.proxies[0].listenOverflows).toBeNull()
	})

	it('keeps the parsed config for five minutes, then parses again only when a file changed', async () => {
		await hostNginx()
		expect((await sampler.sample(0))?.proxies[0].capacity).toBe(2000)

		await file('etc/nginx/nginx.conf', 'worker_processes 4; events { worker_connections 1000; }')
		expect((await sampler.sample(60_000))?.proxies[0].capacity).toBe(2000)
		expect((await sampler.sample(6 * 60_000))?.proxies[0].capacity).toBe(4000)

		await utimes(join(root, 'etc/nginx/nginx.conf'), new Date(0), new Date(0))
		await file('etc/nginx/nginx.conf', 'worker_processes 1; events { worker_connections 1000; }')
		expect((await sampler.sample(7 * 60_000))?.proxies[0].capacity).toBe(4000)
		expect((await sampler.sample(13 * 60_000))?.proxies[0].capacity).toBe(1000)
	})

	it('has no capacity when the config can\'t be read, and counts only ports 80 and 443', async () => {
		await hostNginx()
		await rm(join(root, 'etc/nginx/nginx.conf'))
		expect((await sampler.sample(0))?.proxies[0]).toEqual(expect.objectContaining({ capacity: null, activeConnections: 3 }))
	})

	it('counts every listening port in a pod\'s namespace, and takes Traefik\'s capacity from its limit', async () => {
		await file('proc/30/comm', 'traefik\n')
		await file('proc/30/cmdline', 'traefik')
		await file('proc/30/cgroup', '0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-x.scope\n')
		await file('proc/30/limits', 'Max open files            1048576              1048576              files\n')
		await file('proc/30/net/tcp', row(0, '1F90', '0A') + row(1, '1F90', '01') + row(2, '0050', '01'))
		await file('proc/sys/fs/file-nr', '1\t0\t2\n')

		expect((await sampler.sample(0))?.proxies).toEqual([expect.objectContaining({
			kind: EdgeProtocol.ProxyKind.traefik, scope: EdgeProtocol.ProxyScope.pod, fdLimit: 1048576, capacity: 1048576, activeConnections: 1,
		})])
	})

	it('takes ingress-nginx\'s capacity from the cluster\'s settings, cached for ten minutes, and null without them', async () => {
		await file('proc/sys/fs/file-nr', '1\t0\t2\n')
		await file('proc/40/comm', 'nginx\n')
		await file('proc/40/cmdline', 'nginx: master process /usr/bin/nginx')
		await file('proc/40/cgroup', '0::/kubepods.slice/kubepods-pod2.slice/cri-containerd-y.scope\n')
		await file('proc/40/limits', 'Max open files            1048576              1048576              files\n')
		mockKubernetes.isConfigured.mockReturnValue(true)
		mockKubernetes.ingressNginxSettings.mockResolvedValue({ workerProcesses: 4, workerConnections: 16384, workerRlimitNofile: null, http2: true })

		expect((await sampler.sample(0))?.proxies[0]).toEqual(expect.objectContaining({ kind: EdgeProtocol.ProxyKind.ingressNginx, capacity: 65536 }))
		await sampler.sample(60_000)
		expect(mockKubernetes.ingressNginxSettings).toHaveBeenCalledTimes(1)

		mockKubernetes.ingressNginxSettings.mockRejectedValue(new Error('forbidden'))
		expect((await sampler.sample(11 * 60_000))?.proxies[0].capacity).toBeNull()
	})

	it('is null without a readable /proc, never throwing', async () => {
		await expect(sampler.sample(0)).resolves.toBeNull()
	})

	it('is null on a host that isn\'t Linux', async () => {
		await hostNginx()
		Object.defineProperty(process, 'platform', { value: 'darwin' })
		await expect(sampler.sample(0)).resolves.toBeNull()
	})
})
