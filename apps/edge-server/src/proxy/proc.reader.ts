import { EdgeProtocol } from '@enver/edge-protocol'
import { Injectable } from '@nestjs/common'

import { HostFs } from '../security-audit/host-fs'
import { ProxyTypes } from './proxy.types'

/** What the agent may read about the reverse proxies from `/proc` without root: which of them run, their
 *  descriptor limits, and the sockets and listen-queue counters of their network namespace. Anything
 *  unreadable is null, never an error. */
@Injectable()
export class ProcReader {
	constructor(private readonly fs: HostFs) {}

	/** `max` is null when the kernel reports no real limit (file-max is LONG_MAX on modern systems). */
	async fileHandles(): Promise<{ allocated: number; max: number | null } | null> {
		const text = await this.readText(ProxyTypes.FILE_NR)
		const fields = text?.trim().split(/\s+/)
		if (!fields || fields.length < 3 || !/^\d+$/.test(fields[0]) || !/^\d+$/.test(fields[2])) return null
		const allocated = Number(fields[0])
		const max = BigInt(fields[2])
		if (!Number.isSafeInteger(allocated)) return null
		return { allocated, max: max >= ProxyTypes.UNLIMITED_FILE_MAX ? null : Number(max) }
	}

	async kernel(): Promise<ProxyTypes.KernelLimits> {
		const [fileMax, nrOpen, somaxconn, tcpMaxSynBacklog, range] = await Promise.all([
			this.readNumber(ProxyTypes.FILE_MAX),
			this.readNumber(ProxyTypes.NR_OPEN),
			this.readNumber(ProxyTypes.SOMAXCONN),
			this.readNumber(ProxyTypes.TCP_MAX_SYN_BACKLOG),
			this.readText(ProxyTypes.LOCAL_PORT_RANGE),
		])
		const bounds = range?.trim().split(/\s+/).map(Number)
		const localPortRange = bounds && bounds.length === 2 && bounds.every(Number.isInteger) ? { from: bounds[0], to: bounds[1] } : null
		return { fileMax, nrOpen, somaxconn, tcpMaxSynBacklog, localPortRange }
	}

	/** The running nginx and Traefik, one group per proxy instance. Throws when `/proc` has no processes
	 *  to list (unreadable, or not Linux). */
	async discover(): Promise<ProxyTypes.ProxyGroup[]> {
		const pids = (await this.fs.list(ProxyTypes.PROC_DIR)).filter((name) => /^\d+$/.test(name)).map(Number).slice(0, ProxyTypes.MAX_PROCESSES)
		if (pids.length === 0) throw new ProxyTypes.ProcUnavailableError('/proc has no processes to read')

		const found: ProxyTypes.FoundProcess[] = []
		for (let i = 0; i < pids.length; i += ProxyTypes.PROC_READ_BATCH) {
			const batch = await Promise.all(pids.slice(i, i + ProxyTypes.PROC_READ_BATCH).map((pid) => this.identify(pid)))
			for (const process of batch) if (process) found.push(process)
		}
		return this.group(found)
	}

	async sockets(pid: number): Promise<ProxyTypes.TcpSockets | null> {
		const texts = await Promise.all(['tcp', 'tcp6'].map((table) => this.fs.readUntilEnd(`${ProxyTypes.PROC_DIR}/${pid}/net/${table}`, ProxyTypes.PROC_NET_MAX_BYTES)))
		if (texts.every((text) => text === null)) return null
		const sockets: ProxyTypes.TcpSockets = { listening: new Set(), established: new Map() }
		for (const text of texts) if (text) this.parseSockets(text.toString('utf8'), sockets)
		return sockets
	}

	async listenCounters(pid: number): Promise<ProxyTypes.ListenCounters | null> {
		const text = await this.readText(`${ProxyTypes.PROC_DIR}/${pid}/net/netstat`, ProxyTypes.PROC_NET_MAX_BYTES)
		return text === null ? null : this.parseNetstat(text)
	}

	/** `TcpExt:` has a line of names followed by one of values. */
	parseNetstat(text: string): ProxyTypes.ListenCounters | null {
		const lines = text.split('\n').filter((line) => line.startsWith('TcpExt:'))
		if (lines.length < 2) return null
		const names = lines[0].split(/\s+/)
		const values = lines[1].split(/\s+/)
		const overflows = Number(values[names.indexOf('ListenOverflows')])
		const drops = Number(values[names.indexOf('ListenDrops')])
		return names.includes('ListenOverflows') && names.includes('ListenDrops') && Number.isFinite(overflows) && Number.isFinite(drops) ? { overflows, drops } : null
	}

	/** Rows of `/proc/net/tcp{,6}`: `sl local_address rem_address st ...`, ports in hex. */
	parseSockets(text: string, into: ProxyTypes.TcpSockets): void {
		for (const line of text.split('\n')) {
			const fields = line.trim().split(/\s+/)
			if (fields.length < 4 || !/^\d+:$/.test(fields[0])) continue
			const match = /:([0-9A-Fa-f]{4})$/.exec(fields[1])
			if (!match) continue
			const port = parseInt(match[1], 16)
			if (fields[3] === ProxyTypes.TCP_LISTEN) into.listening.add(port)
			else if (fields[3] === ProxyTypes.TCP_ESTABLISHED) into.established.set(port, (into.established.get(port) ?? 0) + 1)
		}
	}

	/** nginx's master and workers, and Traefik; `comm` first, since it is the cheap file to read. */
	private async identify(pid: number): Promise<ProxyTypes.FoundProcess | null> {
		const comm = (await this.readText(`${ProxyTypes.PROC_DIR}/${pid}/comm`, ProxyTypes.COMM_MAX_BYTES))?.trim()
		if (comm !== 'nginx' && comm !== 'traefik') return null
		const cmdline = ((await this.fs.readUntilEnd(`${ProxyTypes.PROC_DIR}/${pid}/cmdline`, ProxyTypes.CMDLINE_MAX_BYTES))?.toString('utf8') ?? '').replace(/\0/g, ' ').trim()
		let role = ProxyTypes.Role.main
		if (comm === 'nginx') {
			if (cmdline.startsWith('nginx: master process')) role = ProxyTypes.Role.master
			else if (cmdline.startsWith('nginx: worker process')) role = ProxyTypes.Role.worker
			else return null
		}
		const cgroup = (await this.readText(`${ProxyTypes.PROC_DIR}/${pid}/cgroup`)) ?? ''
		const scope = this.scopeOf(cgroup)
		const kind = comm === 'traefik' ? EdgeProtocol.ProxyKind.traefik : scope === EdgeProtocol.ProxyScope.pod ? EdgeProtocol.ProxyKind.ingressNginx : EdgeProtocol.ProxyKind.nginx
		return { pid, kind, scope, group: this.groupOf(cgroup, scope), role, cmdline }
	}

	private scopeOf(cgroup: string): EdgeProtocol.ProxyScope {
		if (cgroup.includes('kubepods')) return EdgeProtocol.ProxyScope.pod
		if (/docker|containerd|libpod|crio/.test(cgroup)) return EdgeProtocol.ProxyScope.container
		return EdgeProtocol.ProxyScope.host
	}

	/** A pod's containers share its network namespace, so the container's own segment is cut off. */
	private groupOf(cgroup: string, scope: EdgeProtocol.ProxyScope): string {
		if (scope === EdgeProtocol.ProxyScope.host) return 'host'
		const lines = cgroup.split('\n').map((line) => line.split(':').slice(2).join(':')).filter(Boolean)
		const path = lines.find((line) => line.includes(scope === EdgeProtocol.ProxyScope.pod ? 'kubepods' : 'docker')) ?? lines[0] ?? ''
		const segments = path.split('/').filter(Boolean)
		return `${scope}:${(scope === EdgeProtocol.ProxyScope.pod ? segments.slice(0, -1) : segments).join('/')}`
	}

	private async group(processes: ProxyTypes.FoundProcess[]): Promise<ProxyTypes.ProxyGroup[]> {
		const groups = new Map<string, ProxyTypes.FoundProcess[]>()
		for (const process of processes) {
			const key = `${process.kind}|${process.group}`
			groups.set(key, [...groups.get(key) ?? [], process])
		}
		const result: ProxyTypes.ProxyGroup[] = []
		for (const [key, members] of groups) {
			const workers = members.filter((m) => m.role !== ProxyTypes.Role.master)
			const master = members.find((m) => m.role === ProxyTypes.Role.master)
			const [first] = workers.length ? workers : members
			const limits = await Promise.all((workers.length ? workers : members).slice(0, ProxyTypes.MAX_WORKER_LIMIT_READS).map((m) => this.openFilesLimit(m.pid)))
			const known = limits.filter((limit): limit is number => limit !== null)
			result.push({
				kind: first.kind,
				scope: first.scope,
				key,
				pid: (master ?? first).pid,
				workers: workers.length,
				fdLimit: known.length === limits.length && known.length > 0 ? Math.min(...known) : null,
				configPath: master ? /\s-c\s+(\/\S+)/.exec(master.cmdline)?.[1] ?? null : null,
			})
		}
		return result
	}

	/** The soft limit of `Max open files`; null when unreadable or unlimited. */
	private async openFilesLimit(pid: number): Promise<number | null> {
		const text = await this.readText(`${ProxyTypes.PROC_DIR}/${pid}/limits`)
		const match = text ? /^Max open files\s+(\S+)\s+\S+\s+files/m.exec(text) : null
		const value = match ? Number(match[1]) : NaN
		return Number.isFinite(value) ? value : null
	}

	private async readNumber(path: string): Promise<number | null> {
		const text = (await this.readText(path))?.trim()
		const value = text ? Number(text) : NaN
		return Number.isFinite(value) && value >= 0 ? value : null
	}

	private async readText(path: string, maxBytes = ProxyTypes.PROC_FILE_MAX_BYTES): Promise<string | null> {
		return (await this.fs.readUntilEnd(path, maxBytes))?.toString('utf8') ?? null
	}
}
