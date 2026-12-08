import { Injectable } from '@nestjs/common'

import { ProxyTypes } from './proxy.types'

/** Counts the three errors that mean a proxy ran out of descriptors or connections. Only counts leave
 *  this class: no line, and so no client address, is kept. */
@Injectable()
export class ProxyErrorCounter {
	/** `since` (epoch ms) skips lines before it; a line without a readable time counts only when there is no `since`. */
	count(lines: string[], timeOf: (line: string) => number | null, since: number | null): ProxyTypes.ErrorCounts {
		const counts: ProxyTypes.ErrorCounts = { tooManyOpenFiles: 0, fileTableOverflow: 0, workerConnectionsExhausted: 0, firstAt: null, lastAt: null }
		for (const line of lines) {
			const kind = this.kind(line)
			if (!kind) continue
			const at = timeOf(line)
			if (since !== null && (at === null || at < since)) continue
			counts[kind]++
			if (at !== null) {
				counts.firstAt = counts.firstAt === null ? at : Math.min(counts.firstAt, at)
				counts.lastAt = counts.lastAt === null ? at : Math.max(counts.lastAt, at)
			}
		}
		return counts
	}

	/** nginx writes its log in the server's local time. */
	nginxTime(line: string): number | null {
		const match = ProxyTypes.NGINX_LOG_TIME.exec(line)
		if (!match) return null
		const [year, month, day, hour, minute, second] = match.slice(1).map(Number)
		return new Date(year, month - 1, day, hour, minute, second).getTime()
	}

	/** The RFC 3339 prefix of a pod log line read with `timestamps`. */
	k8sTime(line: string): number | null {
		const match = ProxyTypes.K8S_LOG_TIME.exec(line)
		return match ? new Date(match[1]).getTime() : null
	}

	private kind(line: string): 'tooManyOpenFiles' | 'fileTableOverflow' | 'workerConnectionsExhausted' | null {
		if (ProxyTypes.ERROR_PATTERNS.fileTableOverflow.test(line)) return 'fileTableOverflow'
		if (ProxyTypes.ERROR_PATTERNS.tooManyOpenFiles.test(line)) return 'tooManyOpenFiles'
		if (ProxyTypes.ERROR_PATTERNS.workerConnectionsExhausted.test(line)) return 'workerConnectionsExhausted'
		return null
	}
}
