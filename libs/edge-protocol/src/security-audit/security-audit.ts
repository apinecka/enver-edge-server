import type { EdgeProtocol } from '../edge-protocol.types'

/** The host security audit an edge server runs on request (`security.audit` job) and reports back
 *  (`security.audit.response`). Only Linux hosts of a supported distribution family are audited; the
 *  agent stays unprivileged and reads only what its groups allow, so every section may be partial.
 *  IP addresses never leave the host: logins carry only whether their source is new or followed
 *  failures. The api treats the report as untrusted input and enforces `LIMITS` itself. */
export namespace SecurityAudit {
	/** A systemd journal cursor (`__CURSOR`). */
	export const JOURNAL_CURSOR_REGEX = /^s=[0-9a-f]{32};i=[0-9a-f]{1,16};b=[0-9a-f]{32};m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$/
	/** A position in `/var/log/auth.log` (`auth-log:<inode>:<byte offset>`), for hosts without a readable journal. */
	export const AUTH_LOG_CURSOR_REGEX = /^auth-log:[0-9]{1,20}:[0-9]{1,20}$/
	/** A position in an nginx error log (`nginx-log:<inode>:<byte offset>`). */
	export const NGINX_LOG_CURSOR_REGEX = /^nginx-log:[0-9]{1,20}:[0-9]{1,20}$/
	/** The time a Kubernetes pod log was read up to (`k8s-log:<RFC 3339 UTC>`), the next read's `sinceTime`. */
	export const K8S_LOG_CURSOR_REGEX = /^k8s-log:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/
	export const CURSOR_MAX_LENGTH = 256

	/** Without a cursor (the first run, or one the agent can't use) the logins of this many hours are read. */
	export const INITIAL_WINDOW_HOURS = 24

	/** Groups the agent's user needs: `adm` reads `/var/log/auth.log`, `systemd-journal` the journal.
	 *  Never `docker`, although it would reach everything through a container: that would bypass the
	 *  rule that the agent touches only what it labelled as its own. */
	export const REQUIRED_GROUPS = ['adm', 'systemd-journal'] as const

	export const LIMITS = {
		logins: 500,
		topUsernames: 10,
		packages: 500,
		rebootPackages: 50,
		listItems: 50,
		ports: 16,
		listeningPorts: 256,
		vpnInterfaces: 16,
		accounts: 100,
		groupMembers: 100,
		persistenceFiles: 500,
		processes: 50,
		/** Installed packages in the `packages` section; a host with more sends the first ones by name. */
		installedPackages: 10_000,
		unreadableFiles: 20,
		proxies: 8,
		proxyServers: 100,
		errors: 20,
		shortString: 64,
		string: 256,
	} as const

	export function isValidCursor(cursor: unknown): cursor is string {
		return typeof cursor === 'string' && cursor.length <= CURSOR_MAX_LENGTH
			&& (JOURNAL_CURSOR_REGEX.test(cursor) || AUTH_LOG_CURSOR_REGEX.test(cursor))
	}

	export function isValidProxyCursor(cursor: unknown): cursor is string {
		return typeof cursor === 'string' && cursor.length <= CURSOR_MAX_LENGTH
			&& (NGINX_LOG_CURSOR_REGEX.test(cursor) || K8S_LOG_CURSOR_REGEX.test(cursor))
	}

	export enum DistroFamily {
		debian = 'debian',
	}

	export enum RefusalReason {
		/** `securityAudit` isn't on in the edge server's settings (or the api didn't send it). */
		disabled = 'disabled',
		invalidCursor = 'invalid_cursor',
		/** Another audit still runs. */
		busy = 'busy',
	}

	export enum LoginMethod {
		key = 'key',
		password = 'password',
		other = 'other',
	}

	export enum LoginSource {
		journal = 'journal',
		authLog = 'auth-log',
	}

	export enum Section {
		os = 'os',
		ssh = 'ssh',
		logins = 'logins',
		updates = 'updates',
		ports = 'ports',
		accounts = 'accounts',
		persistence = 'persistence',
		processes = 'processes',
		sudo = 'sudo',
		firewall = 'firewall',
		packages = 'packages',
		proxy = 'proxy',
	}

	/** Groups whose members can become root: `sudo`/`admin`/`wheel` through sudo, `docker` through the
	 *  Docker socket. */
	export const PRIVILEGED_GROUPS = ['sudo', 'admin', 'wheel', 'docker'] as const

	/** Directories anyone may write to; a program started from one is a typical sign of a break-in. */
	export const TEMP_DIRS = ['/tmp', '/dev/shm', '/var/tmp'] as const

	/** HMAC-SHA256 in hex. */
	export const HASH_REGEX = /^[0-9a-f]{64}$/

	export interface JobPayload {
		queryId: string
		/** The `logins.cursor` of the previous report, `null` on the first run. */
		cursor: string | null
		/** The `packages.hash` of the list the api holds. The agent sends the list only when its own hash
		 *  differs; absent (an older api) or null asks for it. */
		packagesHash?: string | null
		/** The `proxy.proxies[].errors.cursor` of the previous report, by `ProxyInfo.key`; absent (an older
		 *  api) or null reads the initial window. */
		proxyCursors?: ProxyCursor[] | null
	}

	export type ProxyCursor = { key: string; cursor: string }

	export interface OsSection {
		/** `ID` and `VERSION_ID` from `/etc/os-release`. */
		id: string
		versionId: string | null
		prettyName: string | null
		codename: string | null
		kernel: {
			running: string
			/** The newest kernel in `/boot`; a newer one than `running` needs a reboot. */
			newestInstalled: string | null
			rebootNeeded: boolean | null
		}
		/** `/var/run/reboot-required` (Ubuntu, and Debian with `needrestart`/`unattended-upgrades`). */
		rebootRequired: {
			required: boolean
			/** Its mtime. */
			since: string | null
			packages: string[]
		}
		unattendedUpgrades: {
			installed: boolean
			/** `APT::Periodic::Unattended-Upgrade` (`/etc/apt/apt.conf.d`, `20auto-upgrades`); null when unset. */
			enabled: boolean | null
			updatePackageLists: boolean | null
		}
	}

	export interface ServicePresence {
		installed: boolean
		active: boolean | null
	}

	export interface SshSection {
		/** `openssh-server` per dpkg; the rest is null without it. */
		installed: boolean
		version: string | null
		/** Effective values: what the config sets (first occurrence wins, as in sshd), or OpenSSH's
		 *  default. Values are lower-case as sshd matches them. */
		config: {
			permitRootLogin: string
			passwordAuthentication: string
			kbdInteractiveAuthentication: string
			pubkeyAuthentication: string
			permitEmptyPasswords: string
			maxAuthTries: number
			x11Forwarding: string
			allowUsers: string[]
			allowGroups: string[]
			/** From `ssh.socket` when socket activation is on, from `Port` otherwise. */
			ports: number[]
			/** Weak algorithms the config explicitly enables in `Ciphers`, `KexAlgorithms` or `MACs`. */
			weakAlgorithms: string[]
			/** `Match` blocks may override the values above for some connections; they are not evaluated. */
			hasMatchBlocks: boolean
		} | null
		/** `ssh.socket` is enabled or active: systemd listens and starts sshd per connection. */
		socketActivated: boolean | null
		fail2ban: ServicePresence
		crowdsec: ServicePresence
	}

	export interface Login {
		at: string
		username: string
		method: LoginMethod
		/** The source never logged in successfully before (90 days); null when the agent can't tell
		 *  (no state directory, or the first run, which only learns). */
		newSource: boolean | null
		/** The source failed at least `AFTER_FAILURES_THRESHOLD` times in the 24 h before. */
		afterFailures: boolean
	}

	export interface LoginsSection {
		source: LoginSource | null
		/** Where the next run continues; pass it back in the next job. */
		cursor: string | null
		/** Set when the run read a window by time (no usable cursor): the start of that window. */
		windowStart: string | null
		/** The oldest entry the journal still holds, and whether it survives a reboot. A volatile journal
		 *  after a restart means the logins before that time are unknown, not absent. */
		journal: { persistent: boolean; firstEntryAt: string | null } | null
		successful: Login[]
		successfulTotal: number
		failures: {
			total: number
			existingUsers: number
			nonExistingUsers: number
			/** Number of distinct source addresses; the addresses themselves stay on the host. */
			distinctSources: number
			topUsernames: { username: string; count: number }[]
		}
		/** The run hit the output limit; the cursor continues where it stopped. */
		truncated: boolean
	}

	export interface PackageUpdate {
		name: string
		installedVersion: string | null
		candidateVersion: string
	}

	export interface UpdatesSection {
		/** From a `*-security` suite. */
		security: PackageUpdate[]
		/** Ubuntu Pro: `esm-infra` and `esm-apps`. */
		esmInfra: PackageUpdate[]
		esmApps: PackageUpdate[]
		regular: PackageUpdate[]
		/** Packages apt left out of the simulated upgrade (phased or kept back), at most `LIMITS.packages`.
		 *  Absent: an older agent. */
		deferred?: string[]
		/** Before `LIMITS.packages` cut the lists. */
		counts: { security: number; esmInfra: number; esmApps: number; regular: number }
		/** When the package lists were last refreshed. */
		cacheUpdatedAt: string | null
	}

	export interface PermissionsSection {
		/** Of `REQUIRED_GROUPS`, the ones the agent's process doesn't have (a group added later
		 *  applies after the service restarts). */
		missingGroups: string[]
		readable: {
			journal: boolean
			/** null: the host has no `/var/log/auth.log`. */
			authLog: boolean | null
			sshdConfig: boolean
		}
		/** sshd config files that couldn't be read (e.g. a root-only `50-cloud-init.conf`). */
		unreadableFiles: string[]
		/** `StateDirectory=` of the systemd unit; without it (a unit from an older package) new sources can't be told. */
		stateDirectory: boolean
	}

	/** Sockets bound to every address (`0.0.0.0` or `::`) per `/proc/net/{tcp,udp}{,6}`. Sockets bound to
	 *  one address, loopback included, aren't reported. */
	export interface PortsSection {
		/** TCP ports listening; sorted, each once. */
		listening: number[]
		/** UDP ports bound and not connected (a VPN, DNS...); sorted, each once. Absent from older agents. */
		udpListening?: number[]
		/** The host's VPN interfaces from `/sys/class/net`, by name. Absent from older agents. */
		vpnInterfaces?: VpnInterface[]
	}

	export enum VpnKind {
		wireguard = 'wireguard',
		tun = 'tun',
		tap = 'tap',
	}

	export interface VpnInterface {
		name: string
		kind: VpnKind
	}

	export interface Account {
		name: string
		uid: number
		/** Its shell lets it log in (not `nologin`, `false` and the like). */
		loginShell: boolean
	}

	/** From `/etc/passwd` and `/etc/group`, only the accounts that can matter - never the whole list of
	 *  system accounts. */
	export interface AccountsSection {
		/** Accounts with UID 0, a login shell or a membership in a privileged group. */
		accounts: Account[]
		/** The `PRIVILEGED_GROUPS` the host has, with their members (primary group included). */
		groups: { name: string; members: string[] }[]
	}

	export interface PersistenceFile {
		path: string
		/** HMAC-SHA256 of the content keyed with the host's machine id, so it shows a change but can't be
		 *  matched against guessed contents; null when the file can't be read or the host has no machine id. */
		hash: string | null
	}

	/** Places a program can make itself start from again: names and hashes only, never the contents. */
	export interface PersistenceSection {
		/** `/etc/ld.so.preload` exists and isn't empty: every program then loads the libraries it names. */
		ldSoPreload: boolean
		/** `/etc/crontab`, `/etc/cron.d/*`, `/etc/cron.{hourly,daily,weekly,monthly,yearly}/*`,
		 *  `/etc/systemd/system/*.service|*.timer` and `/etc/rc.local`, sorted by path. */
		files: PersistenceFile[]
	}

	export interface SuspiciousProcess {
		/** Its `comm` (at most 15 characters). The command line is matched on the host only, since it can
		 *  hold passwords. */
		name: string
		/** The id of the known miner it matched, if any. */
		signature: string | null
		/** Of `TEMP_DIRS`, the one it was started from, if any. */
		location: string | null
	}

	export interface ProcessesSection {
		scanned: number
		/** Processes of other users, whose executable the agent may not resolve; their name and command
		 *  line were still checked. */
		exeUnreadable: number
		suspicious: SuspiciousProcess[]
	}

	/** sudo's failures since the previous run, from the same journal or auth log as the logins. */
	export interface SudoSection {
		/** Wrong passwords (`pam_unix(sudo:auth): authentication failure`). */
		authFailures: number
		/** Attempts by users who may not use sudo. */
		notInSudoers: number
		topUsernames: { username: string; count: number }[]
	}

	export interface FirewallSection {
		/** `ENABLED` of `/etc/ufw/ufw.conf`; `installed` false without the file, `enabled` null when unreadable. */
		ufw: { installed: boolean; enabled: boolean | null }
	}

	/** An installed package as dpkg knows it - names and versions only, nothing about the host's users. */
	export interface InstalledPackage {
		name: string
		version: string
		arch: string
		/** The source package it was built from, when it differs from `name`/`version`; vulnerability
		 *  databases track source packages. */
		source: string | null
		sourceVersion: string | null
	}

	/** The installed packages, which the api's workers scan for known vulnerabilities. The list is sent
	 *  only when it changed (`JobPayload.packagesHash`). */
	export interface PackagesSection {
		/** SHA-256 (hex) of the list, sorted by name and architecture and cut to `LIMITS.installedPackages`. */
		hash: string
		/** Installed packages before the cut. */
		count: number
		/** Null when the api already holds the list with this hash. */
		list: InstalledPackage[] | null
	}

	/** The reverse proxy's connection capacity and config. Counts and config values only: no log lines
	 *  and no client addresses leave the host. */
	export type ProxySection = {
		kernel: {
			fileMax: number | null
			nrOpen: number | null
			somaxconn: number | null
			tcpMaxSynBacklog: number | null
			localPortRange: { from: number; to: number } | null
		}
		/** At most `LIMITS.proxies`; empty means no supported proxy was found. */
		proxies: ProxyInfo[]
	}

	export type ProxyInfo = {
		/** Stable id: `host:nginx`, `k8s:<namespace>/<deployment>`. */
		key: string
		kind: EdgeProtocol.ProxyKind
		source: 'host' | 'kubernetes'
		version: string | null
		workerProcesses: number | null
		workerConnections: number | null
		/** nginx's `worker_rlimit_nofile`, ingress-nginx's `max-worker-open-files`. */
		workerRlimitNofile: number | null
		/** Soft `nofile` limit of a running worker (host only). */
		fdLimit: number | null
		capacity: number | null
		http2: {
			/** ingress-nginx's `use-http2`; Traefik always serves HTTP/2 over TLS. */
			enabled: boolean | null
			/** Host nginx only: every server block listening with `ssl`, at most `LIMITS.proxyServers`. */
			servers: TlsServer[]
		}
		/** Null: the log is unreadable or wasn't collected. */
		errors: ProxyErrors | null
		/** Config includes and logs the agent couldn't read (paths only). */
		unreadableFiles: string[]
	}

	export type TlsServer = {
		names: string[]
		/** The `listen` parameters, e.g. `443 ssl`, `[::]:443 ssl`. */
		listen: string
		file: string
		line: number
		/** `listen ... http2`, or `http2 on` in the block or inherited from the `http` block. */
		http2: boolean
	}

	export type ProxyErrors = {
		/** Where the next run continues (`NGINX_LOG_CURSOR_REGEX` or `K8S_LOG_CURSOR_REGEX`). */
		cursor: string | null
		/** Set when no usable cursor was passed: the start of the `INITIAL_WINDOW_HOURS` read. */
		windowStart: string | null
		/** `(24: Too many open files)`: the process's own limit. */
		tooManyOpenFiles: number
		/** `(23: Too many open files in system)`: `fs.file-max`. */
		fileTableOverflow: number
		/** `worker_connections are not enough`. */
		workerConnectionsExhausted: number
		firstAt: string | null
		lastAt: string | null
		/** The output cap was hit; the cursor continues where it stopped. */
		truncated: boolean
	}

	export interface Report {
		family: DistroFamily
		collectedAt: string
		/** Null when the section failed; its error is in `errors`. */
		os: OsSection | null
		ssh: SshSection | null
		logins: LoginsSection | null
		updates: UpdatesSection | null
		/** Sections added in later agents are optional: an older agent leaves them out, which means "not
		 *  collected" (and gives the api no baseline), while null means the section failed. */
		ports?: PortsSection | null
		accounts?: AccountsSection | null
		persistence?: PersistenceSection | null
		processes?: ProcessesSection | null
		sudo?: SudoSection | null
		firewall?: FirewallSection | null
		packages?: PackagesSection | null
		proxy?: ProxySection | null
		permissions: PermissionsSection
		errors: { section: Section; message: string }[]
	}

	export type Result =
		| { status: 'ok' | 'partial'; report: Report }
		| { status: 'unsupported'; platform: string; osId: string | null; osVersionId: string | null }
		| { status: 'refused'; reason: RefusalReason }

	export const AFTER_FAILURES_THRESHOLD = 5
	export const AFTER_FAILURES_WINDOW_HOURS = 24
	export const KNOWN_SOURCE_DAYS = 90
}
