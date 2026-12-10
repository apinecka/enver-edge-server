import { EdgeProtocol } from '@enver/edge-protocol'
import { mkdir, mkdtemp, rm, writeFile } from 'fs/promises'
import { tmpdir } from 'os'
import { dirname, join } from 'path'

import { HostFs } from '../security-audit/host-fs'
import { ProcReader } from './proc.reader'

const NETSTAT = `TcpExt: SyncookiesSent SyncookiesRecv ListenOverflows ListenDrops TCPTimeouts
TcpExt: 0 0 12 15 99
IpExt: InNoRoutes InTruncatedPkts
IpExt: 0 0
`

const TCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0
   2: 00000000:01BB 010071CB:C738 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
   3: 00000000:01BB 010071CB:C739 01 00000000:00000000 00:00000000 00000000     0        0 4 1 0000000000000000 100 0 0 10 0
   4: 00000000:0050 010071CB:C73A 01 00000000:00000000 00:00000000 00000000     0        0 5 1 0000000000000000 100 0 0 10 0
   5: 00000000:1F90 010071CB:C73B 06 00000000:00000000 00:00000000 00000000     0        0 6 1 0000000000000000 100 0 0 10 0
`

const LIMITS = (soft: string) => `Limit                     Soft Limit           Hard Limit           Units
Max cpu time              unlimited            unlimited            seconds
Max open files            ${soft}                  524288               files
Max locked memory         8388608              8388608              bytes
`

describe('ProcReader', () => {
	let root: string
	let reader: ProcReader

	async function file(path: string, content: string) {
		await mkdir(join(root, dirname(path)), { recursive: true })
		await writeFile(join(root, path), content)
	}

	async function process(pid: number, comm: string, cmdline: string, cgroup: string, soft = '1024') {
		await file(`proc/${pid}/comm`, `${comm}\n`)
		await file(`proc/${pid}/cmdline`, cmdline.split(' ').join('\0') + '\0')
		await file(`proc/${pid}/cgroup`, cgroup)
		await file(`proc/${pid}/limits`, LIMITS(soft))
	}

	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'enver-proc-capacity-'))
		reader = new ProcReader(new HostFs(root))
	})
	afterEach(async () => {
		await rm(root, { recursive: true, force: true })
	})

	describe('kernel values', () => {
		it('reads the world-readable ones and gives null for the rest', async () => {
			await file('proc/sys/fs/file-nr', '3456\t0\t9223372036854775807\n')
			await file('proc/sys/fs/file-max', '9223372036854775807\n')
			await file('proc/sys/net/core/somaxconn', '4096\n')
			await file('proc/sys/net/ipv4/ip_local_port_range', '32768\t60999\n')
			await expect(reader.fileHandles()).resolves.toEqual({ allocated: 3456, max: null })
			await expect(reader.kernel()).resolves.toEqual({
				fileMax: 9223372036854775807, nrOpen: null, somaxconn: 4096, tcpMaxSynBacklog: null, localPortRange: { from: 32768, to: 60999 },
			})
		})

		it('keeps a real file-max', async () => {
			await file('proc/sys/fs/file-nr', '3456\t0\t808000\n')
			await expect(reader.fileHandles()).resolves.toEqual({ allocated: 3456, max: 808000 })
		})

		it('has no file handles without /proc', async () => {
			await expect(reader.fileHandles()).resolves.toBeNull()
		})
	})

	describe('discover', () => {
		it('finds host nginx with its workers, soft descriptor limit and config file', async () => {
			await process(10, 'nginx', 'nginx: master process /usr/sbin/nginx -c /opt/nginx/nginx.conf', '0::/system.slice/nginx.service\n', '1024')
			await process(11, 'nginx', 'nginx: worker process', '0::/system.slice/nginx.service\n', '65535')
			await process(12, 'nginx', 'nginx: worker process', '0::/system.slice/nginx.service\n', '4096')
			await process(13, 'nginx', 'nginx: cache manager process', '0::/system.slice/nginx.service\n')
			await process(14, 'bash', 'bash', '0::/user.slice\n')

			expect(await reader.discover()).toEqual([{
				kind: EdgeProtocol.ProxyKind.nginx, scope: EdgeProtocol.ProxyScope.host, key: 'nginx|host', pid: 10, workers: 2, fdLimit: 4096, configPath: '/opt/nginx/nginx.conf',
			}])
		})

		it('tells ingress-nginx pods and Traefik from nginx on the host, one group per pod', async () => {
			const pod = (uid: string, container: string) => `0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod${uid}.slice/cri-containerd-${container}.scope\n`
			await process(20, 'nginx', 'nginx: master process /usr/bin/nginx -c /etc/nginx/nginx.conf', pod('aaa', 'c1'))
			await process(21, 'nginx', 'nginx: worker process', pod('aaa', 'c1'), '1048576')
			await process(22, 'nginx', 'nginx: worker process', pod('bbb', 'c2'), '1048576')
			await process(30, 'traefik', 'traefik --entryPoints.web.address=:80', pod('ccc', 'c3'), '1048576')
			await process(40, 'nginx', 'nginx: master process nginx', '0::/system.slice/docker-abcdef.scope\n')

			const groups = await reader.discover()

			expect(groups.map((g) => [g.kind, g.scope, g.workers, g.fdLimit])).toEqual([
				[EdgeProtocol.ProxyKind.ingressNginx, EdgeProtocol.ProxyScope.pod, 1, 1048576],
				[EdgeProtocol.ProxyKind.ingressNginx, EdgeProtocol.ProxyScope.pod, 1, 1048576],
				[EdgeProtocol.ProxyKind.traefik, EdgeProtocol.ProxyScope.pod, 1, 1048576],
				[EdgeProtocol.ProxyKind.nginx, EdgeProtocol.ProxyScope.container, 0, 1024],
			])
			expect(new Set(groups.filter((g) => g.kind === EdgeProtocol.ProxyKind.ingressNginx).map((g) => g.key)).size).toBe(2)
		})

		it('treats an unreadable limits file or cgroup as unknown, never an error', async () => {
			await file('proc/50/comm', 'traefik\n')
			await file('proc/50/cmdline', 'traefik\0')
			const [group] = await reader.discover()
			expect(group).toEqual(expect.objectContaining({ kind: EdgeProtocol.ProxyKind.traefik, scope: EdgeProtocol.ProxyScope.host, fdLimit: null }))
		})

		it('treats an unlimited descriptor limit as unknown', async () => {
			await process(60, 'traefik', 'traefik', '0::/system.slice/traefik.service\n', 'unlimited')
			expect((await reader.discover())[0].fdLimit).toBeNull()
		})

		it('throws when /proc lists no processes', async () => {
			await expect(reader.discover()).rejects.toThrow('/proc')
		})
	})

	describe('network namespace', () => {
		it('reads ListenOverflows and ListenDrops from netstat', async () => {
			await file('proc/10/net/netstat', NETSTAT)
			await expect(reader.listenCounters(10)).resolves.toEqual({ overflows: 12, drops: 15 })
			await expect(reader.listenCounters(11)).resolves.toBeNull()
			expect(reader.parseNetstat('TcpExt: A\nTcpExt: 1\n')).toBeNull()
		})

		it('lists listening ports and counts ESTABLISHED sockets per local port, nothing else', async () => {
			await file('proc/10/net/tcp', TCP)
			await file('proc/10/net/tcp6', '  sl  local_address rem_address   st\n   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 01 0:0\n')
			const sockets = await reader.sockets(10)
			expect([...(sockets?.listening ?? [])].sort((a, b) => a - b)).toEqual([80, 443])
			expect(sockets?.established.get(443)).toBe(3)
			expect(sockets?.established.get(80)).toBe(1)
			expect(sockets?.established.has(8080)).toBe(false)
			await expect(reader.sockets(99)).resolves.toBeNull()
		})
	})
})
