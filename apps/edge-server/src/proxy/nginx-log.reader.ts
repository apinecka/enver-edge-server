import { SecurityAudit } from '@enver/edge-protocol'
import { Injectable } from '@nestjs/common'

import { HostFs } from '../security-audit/host-fs'
import { ProxyTypes } from './proxy.types'
import { ProxyErrorCounter } from './proxy-error-counter'

/** Counts the descriptor and connection errors in an nginx error log since the previous run's cursor
 *  (`nginx-log:<inode>:<offset>`), like the auth log's. The same file with a larger offset continues, a
 *  rotated one (another inode, or shorter than the offset) is read from its start, and without a cursor
 *  the last `INITIAL_WINDOW_HOURS` by the lines' own times. */
@Injectable()
export class NginxLogReader {
	constructor(
		private readonly fs: HostFs,
		private readonly counter: ProxyErrorCounter,
	) {}

	/** Throws when the log can't be read (missing included). */
	async read(path: string, cursor: string | null, now: Date): Promise<SecurityAudit.ProxyErrors> {
		const stats = await this.fs.stat(path)
		if (!stats) throw new Error(`${path} doesn't exist`)
		const parsed = cursor && SecurityAudit.NGINX_LOG_CURSOR_REGEX.test(cursor) ? cursor.split(':').slice(1).map(Number) : null

		let start = 0
		let windowStart: Date | null = null
		if (parsed && parsed[0] === stats.ino && parsed[1] <= stats.size) start = parsed[1]
		else if (!parsed) {
			start = Math.max(0, stats.size - ProxyTypes.ERROR_LOG_MAX_BYTES)
			windowStart = new Date(now.getTime() - SecurityAudit.INITIAL_WINDOW_HOURS * 3_600_000)
		}

		const buffer = await this.fs.readRange(path, start, ProxyTypes.ERROR_LOG_MAX_BYTES)
		const end = buffer.lastIndexOf(0x0a) + 1 || (buffer.length === ProxyTypes.ERROR_LOG_MAX_BYTES ? buffer.length : 0)
		const begin = windowStart && start > 0 ? Math.min(buffer.indexOf(0x0a) + 1, end) : 0
		const counts = this.counter.count(buffer.subarray(begin, end).toString('utf8').split('\n'), (line) => this.counter.nginxTime(line), windowStart?.getTime() ?? null)
		return {
			cursor: `nginx-log:${stats.ino}:${start + end}`,
			windowStart: windowStart?.toISOString() ?? null,
			tooManyOpenFiles: counts.tooManyOpenFiles,
			fileTableOverflow: counts.fileTableOverflow,
			workerConnectionsExhausted: counts.workerConnectionsExhausted,
			firstAt: counts.firstAt === null ? null : new Date(counts.firstAt).toISOString(),
			lastAt: counts.lastAt === null ? null : new Date(counts.lastAt).toISOString(),
			truncated: start + buffer.length < stats.size,
		}
	}
}
