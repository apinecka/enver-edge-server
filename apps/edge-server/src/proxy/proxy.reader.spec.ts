import { EdgeProtocol, SecurityAudit } from '@enver/edge-protocol'
import { mkdir, mkdtemp, rm, stat, writeFile } from 'fs/promises'
import { tmpdir } from 'os'
import { dirname, join } from 'path'

import { HostFs } from '../security-audit/host-fs'
import { NginxConfigParser } from './nginx-config.parser'
import { NginxLogReader } from './nginx-log.reader'
import { ProcReader } from './proc.reader'
import { ProxyReader } from './proxy.reader'
import { ProxyCapacity } from './proxy-capacity'
import { ProxyErrorCounter } from './proxy-error-counter'

jest.mock('@enver/domains/kubernetes/kubernetes.service', () => ({ KubernetesService: class {} }))

const mockRunner = { run: jest.fn() }
const mockKubernetes = { isConfigured: jest.fn(), read: jest.fn() }

const NOW = new Date(2026, 11, 8, 12, 0, 0)

describe('ProxyReader', () => {
	let root: string
	let reader: ProxyReader

	async function file(path: string, content: string) {
		await mkdir(join(root, dirname(path)), { recursive: true })
		await writeFile(join(root, path), content)
	}

	async function hostNginx() {
		await file('proc/sys/fs/file-max', '800000\n')
		await file('proc/sys/net/core/somaxconn', '128\n')
		await file('proc/10/comm', 'nginx\n')
		await file('proc/10/cmdline', 'nginx: master process /usr/sbin/nginx')
		await file('proc/10/cgroup', '0::/system.slice/nginx.service\n')
		await file('proc/11/comm', 'nginx\n')
		await file('proc/11/cmdline', 'nginx: worker process')
		await file('proc/11/cgroup', '0::/system.slice/nginx.service\n')
		await file('proc/11/limits', 'Max open files            1024                 1024                 files\n')
		await file('etc/nginx/nginx.conf', `worker_processes 2;
events { worker_connections 1024; }
http {
  server {
    listen 443 ssl;
    server_name app.example.com;
  }
}`)
		await file('var/log/nginx/error.log', '2026/12/08 11:00:00 [crit] 11#11: *1 accept4() failed (24: Too many open files)\n')
	}

	const kubernetesProxy = (overrides: Partial<SecurityAudit.ProxyInfo> = {}): SecurityAudit.ProxyInfo => ({
		key: 'k8s:kube-system/traefik', kind: EdgeProtocol.ProxyKind.traefik, source: 'kubernetes', version: '2.10.5', workerProcesses: null, workerConnections: null,
		workerRlimitNofile: null, fdLimit: null, capacity: null, http2: { enabled: true, servers: [] }, errors: null, unreadableFiles: [], ...overrides,
	})

	beforeEach(async () => {
		jest.clearAllMocks()
		root = await mkdtemp(join(tmpdir(), 'enver-proxy-reader-'))
		const fs = new HostFs(root)
		const counter = new ProxyErrorCounter()
		reader = new ProxyReader(new ProcReader(fs), new NginxConfigParser(fs), new NginxLogReader(fs, counter), mockKubernetes as never, mockRunner as never, new ProxyCapacity())
		mockRunner.run.mockResolvedValue({ stdout: '', stderr: 'nginx version: nginx/1.22.1\n', exitCode: 0, truncated: false })
		mockKubernetes.isConfigured.mockReturnValue(false)
	})
	afterEach(async () => {
		await rm(root, { recursive: true, force: true })
	})

	it('describes host nginx: config, limits, TLS servers, version and the errors since the window start', async () => {
		await hostNginx()

		const section = await reader.read(new Map(), NOW)

		expect(mockRunner.run).toHaveBeenCalledWith('nginx', ['-v'])
		expect(section.kernel).toEqual(expect.objectContaining({ fileMax: 800000, somaxconn: 128, nrOpen: null }))
		expect(section.proxies).toEqual([{
			key: 'host:nginx', kind: EdgeProtocol.ProxyKind.nginx, source: 'host', version: '1.22.1',
			workerProcesses: 2, workerConnections: 1024, workerRlimitNofile: null, fdLimit: 1024, capacity: 2048,
			http2: { enabled: null, servers: [{ names: ['app.example.com'], listen: '443 ssl', file: '/etc/nginx/nginx.conf', line: 5, http2: false }] },
			errors: expect.objectContaining({ tooManyOpenFiles: 1, windowStart: expect.any(String), cursor: expect.stringMatching(SecurityAudit.NGINX_LOG_CURSOR_REGEX) }),
			unreadableFiles: [],
		}])
	})

	it('continues from the cursor of the previous report', async () => {
		await hostNginx()
		const first = await reader.read(new Map(), NOW)
		const cursor = first.proxies[0].errors?.cursor ?? ''
		expect(cursor).toBe(`nginx-log:${(await stat(join(root, 'var/log/nginx/error.log'))).ino}:${(await stat(join(root, 'var/log/nginx/error.log'))).size}`)

		const second = await reader.read(new Map([['host:nginx', cursor]]), NOW)

		expect(second.proxies[0].errors).toEqual(expect.objectContaining({ tooManyOpenFiles: 0, windowStart: null }))
	})

	it('reports an unreadable error log and config by path and leaves the errors null', async () => {
		await hostNginx()
		await rm(join(root, 'var/log/nginx/error.log'))
		await rm(join(root, 'etc/nginx/nginx.conf'))

		const [proxy] = (await reader.read(new Map(), NOW)).proxies

		expect(proxy).toEqual(expect.objectContaining({ errors: null, capacity: null, workerConnections: null, unreadableFiles: ['/etc/nginx/nginx.conf', '/var/log/nginx/error.log'] }))
	})

	it('has an empty list when no supported proxy runs', async () => {
		await file('proc/1/comm', 'systemd\n')
		await expect(reader.read(new Map(), NOW)).resolves.toEqual(expect.objectContaining({ proxies: [] }))
	})

	it('has no version when nginx -v can\'t run', async () => {
		await hostNginx()
		mockRunner.run.mockRejectedValue(new Error('nginx is not installed'))
		expect((await reader.read(new Map(), NOW)).proxies[0].version).toBeNull()
	})

	describe('with a Kubernetes connection', () => {
		beforeEach(() => {
			mockKubernetes.isConfigured.mockReturnValue(true)
		})

		it('adds the cluster\'s controllers after host nginx', async () => {
			await hostNginx()
			mockKubernetes.read.mockResolvedValue({ proxies: [kubernetesProxy()], unreadable: ['k8s:configmaps'] })

			const { proxies } = await reader.read(new Map([['k8s:kube-system/traefik', 'k8s-log:2026-12-08T11:00:00.000Z']]), NOW)

			expect(mockKubernetes.read).toHaveBeenCalledWith(new Map([['k8s:kube-system/traefik', 'k8s-log:2026-12-08T11:00:00.000Z']]), NOW)
			expect(proxies.map((p) => p.key)).toEqual(['host:nginx', 'k8s:kube-system/traefik'])
			expect(proxies[1].unreadableFiles).toEqual(['k8s:configmaps'])
		})

		it('fills in a controller\'s descriptor limit and capacity from its process on the node', async () => {
			await file('proc/30/comm', 'traefik\n')
			await file('proc/30/cmdline', 'traefik')
			await file('proc/30/cgroup', '0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-x.scope\n')
			await file('proc/30/limits', 'Max open files            65536                65536                files\n')
			mockKubernetes.read.mockResolvedValue({ proxies: [kubernetesProxy()], unreadable: [] })

			expect((await reader.read(new Map(), NOW)).proxies[0]).toEqual(expect.objectContaining({ fdLimit: 65536, capacity: 65536 }))
		})

		it('keeps host nginx when the cluster is unreachable and says so', async () => {
			await hostNginx()
			mockKubernetes.read.mockRejectedValue(new Error('connect ECONNREFUSED'))
			const { proxies } = await reader.read(new Map(), NOW)
			expect(proxies).toHaveLength(1)
			expect(proxies[0].unreadableFiles).toEqual(['k8s:unreachable'])
		})

		it('fails the section when nothing could be read at all', async () => {
			await file('proc/1/comm', 'systemd\n')
			mockKubernetes.read.mockResolvedValue({ proxies: [], unreadable: ['k8s:deployments', 'k8s:daemonsets'] })
			await expect(reader.read(new Map(), NOW)).rejects.toThrow('k8s:deployments')
		})
	})
})
