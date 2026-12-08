import { Injectable } from '@nestjs/common'

/** How many connections a proxy can hold. Unknown inputs give null, never a guess. */
@Injectable()
export class ProxyCapacity {
	/** `worker_processes * min(worker_connections, nofile)`. A reverse proxy needs two descriptors per proxied
	 *  request (client and upstream), so the clients it can serve are half of this. An unknown or unlimited
	 *  `nofile` leaves `worker_connections` alone. */
	nginx(workerProcesses: number | null, workerConnections: number | null, fdLimit: number | null): number | null {
		if (workerProcesses === null || workerConnections === null) return null
		return workerProcesses * (fdLimit !== null && fdLimit > 0 ? Math.min(workerConnections, fdLimit) : workerConnections)
	}

	/** Go uses one descriptor per connection. */
	traefik(fdLimit: number | null): number | null {
		return fdLimit !== null && fdLimit > 0 ? fdLimit : null
	}
}
