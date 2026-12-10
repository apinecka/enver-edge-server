import { EdgeProtocol, SecurityAudit } from '@enver/edge-protocol'

export namespace ProxyTypes {
	export const PROC_DIR = '/proc'
	export const FILE_NR = '/proc/sys/fs/file-nr'
	/** From here on a file-max is "no limit" (the kernel reports LONG_MAX). */
	export const UNLIMITED_FILE_MAX = BigInt(2) ** BigInt(62)
	export const FILE_MAX = '/proc/sys/fs/file-max'
	export const NR_OPEN = '/proc/sys/fs/nr_open'
	export const SOMAXCONN = '/proc/sys/net/core/somaxconn'
	export const TCP_MAX_SYN_BACKLOG = '/proc/sys/net/ipv4/tcp_max_syn_backlog'
	export const LOCAL_PORT_RANGE = '/proc/sys/net/ipv4/ip_local_port_range'
	export const PROC_FILE_MAX_BYTES = 8 * 1024
	export const PROC_NET_MAX_BYTES = 8 * 1024 * 1024
	export const CMDLINE_MAX_BYTES = 4096
	export const COMM_MAX_BYTES = 64
	export const MAX_PROCESSES = 20_000
	export const PROC_READ_BATCH = 64
	export const MAX_WORKER_LIMIT_READS = 8
	export const TCP_ESTABLISHED = '01'
	export const TCP_LISTEN = '0A'

	export const NGINX_DIR = '/etc/nginx'
	export const NGINX_CONF = '/etc/nginx/nginx.conf'
	export const NGINX_DEFAULT_ERROR_LOG = '/var/log/nginx/error.log'
	export const NGINX_DEFAULT_WORKER_CONNECTIONS = 512
	export const NGINX_DEFAULT_WORKER_PROCESSES = 1
	export const NGINX_INCLUDE_DEPTH = 16
	export const NGINX_MAX_FILES = 200
	export const NGINX_DEFAULT_PORTS = [80, 443] as const
	export const NGINX_CONFIG_RECHECK_MS = 5 * 60_000

	export const INGRESS_NGINX_DEFAULT_WORKER_CONNECTIONS = 16_384

	export const ERROR_LOG_MAX_BYTES = 16 * 1024 * 1024
	export const K8S_INITIAL_WINDOW_HOURS = SecurityAudit.INITIAL_WINDOW_HOURS
	export const K8S_MAX_SINCE_SECONDS = 30 * 24 * 3600
	export const K8S_TIMEOUT_MS = 30_000
	export const K8S_SETTINGS_REFRESH_MS = 10 * 60_000

	export const HOST_NGINX_KEY = 'host:nginx'

	export const ERROR_PATTERNS = {
		fileTableOverflow: /too many open files in system/i,
		tooManyOpenFiles: /too many open files(?! in system)/i,
		workerConnectionsExhausted: /worker_connections are not enough/i,
	} as const

	/** `2026/12/08 14:03:11 [alert] ...` in the log's own (local) time. */
	export const NGINX_LOG_TIME = /^(\d{4})\/(\d{2})\/(\d{2}) (\d{2}):(\d{2}):(\d{2}) /
	/** The prefix `timestamps=true` puts on a pod log line. */
	export const K8S_LOG_TIME = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z) /

	export enum Role {
		master = 'master',
		worker = 'worker',
		main = 'main',
	}

	export interface FoundProcess {
		pid: number
		kind: EdgeProtocol.ProxyKind
		scope: EdgeProtocol.ProxyScope
		/** Processes of one container, pod or the host share it; so does their network namespace. */
		group: string
		role: Role
		cmdline: string
	}

	/** The processes of one proxy instance in one network namespace. */
	export interface ProxyGroup {
		kind: EdgeProtocol.ProxyKind
		scope: EdgeProtocol.ProxyScope
		key: string
		/** Reads the group's network namespace through it. */
		pid: number
		/** Worker processes (Traefik: the process itself). */
		workers: number
		/** The lowest soft `nofile` of the workers; null when unknown or unlimited. */
		fdLimit: number | null
		/** Of the master: `-c <file>`. */
		configPath: string | null
	}

	export interface TcpSockets {
		listening: Set<number>
		established: Map<number, number>
	}

	export interface ListenCounters {
		overflows: number
		drops: number
	}

	export interface KernelLimits {
		fileMax: number | null
		nrOpen: number | null
		somaxconn: number | null
		tcpMaxSynBacklog: number | null
		localPortRange: { from: number; to: number } | null
	}

	export interface NginxConfig {
		/** `auto` is the CPU count, an absent directive nginx's default of one. */
		workerProcesses: number
		workerConnections: number
		workerRlimitNofile: number | null
		errorLogs: string[]
		listenPorts: number[]
		servers: SecurityAudit.TlsServer[]
		files: { path: string; mtimeMs: number }[]
		unreadableFiles: string[]
	}

	export interface Directive {
		name: string
		args: string[]
		line: number
		file: string
		block: Directive[] | null
	}

	export interface Token {
		value: string
		line: number
		/** A quoted word is never a separator, whatever it holds. */
		quoted: boolean
	}

	export interface ErrorCounts {
		tooManyOpenFiles: number
		fileTableOverflow: number
		workerConnectionsExhausted: number
		firstAt: number | null
		lastAt: number | null
	}

	export interface IngressNginxSettings {
		workerProcesses: number
		workerConnections: number
		workerRlimitNofile: number | null
		http2: boolean
	}

	export class ProcUnavailableError extends Error { public code = 'proc_unavailable' }
}
