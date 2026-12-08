import { SecurityAudit } from '@enver/edge-protocol'
import { Injectable } from '@nestjs/common'
import * as os from 'os'
import { dirname, join, posix } from 'path'

import { HostFs } from '../security-audit/host-fs'
import { ProxyTypes } from './proxy.types'

/** Reads nginx's config the way the agent may: the main file and its `include`s, without `nginx -T`
 *  (which needs root). Only the directives the capacity and HTTP/2 checks need are kept. */
@Injectable()
export class NginxConfigParser {
	constructor(private readonly fs: HostFs) {}

	/** Null when the main file is missing or unreadable; includes that can't be read are listed in `unreadableFiles`. */
	async read(mainFile: string = ProxyTypes.NGINX_CONF): Promise<ProxyTypes.NginxConfig | null> {
		const state = { files: [] as ProxyTypes.NginxConfig['files'], unreadable: [] as string[] }
		const directives = await this.load(mainFile, dirname(mainFile), 0, state)
		if (directives === null) return null
		return { ...this.analyze(directives), files: state.files, unreadableFiles: state.unreadable }
	}

	/** The directives of a file with every `include` replaced by what it includes. Null when the file can't be read. */
	private async load(file: string, base: string, depth: number, state: { files: ProxyTypes.NginxConfig['files']; unreadable: string[] }): Promise<ProxyTypes.Directive[] | null> {
		if (state.files.length >= ProxyTypes.NGINX_MAX_FILES) return []
		let text: string | null
		try {
			text = await this.fs.read(file)
		} catch {
			state.unreadable.push(file)
			return null
		}
		if (text === null) return null
		state.files.push({ path: file, mtimeMs: (await this.fs.statIfPossible(file))?.mtimeMs ?? 0 })
		const tokens = this.tokenize(text)
		return this.expand(this.parse(tokens, file), base, depth, state)
	}

	private async expand(directives: ProxyTypes.Directive[], base: string, depth: number, state: { files: ProxyTypes.NginxConfig['files']; unreadable: string[] }): Promise<ProxyTypes.Directive[]> {
		const result: ProxyTypes.Directive[] = []
		for (const directive of directives) {
			if (directive.name === 'include' && directive.args.length === 1) {
				if (depth >= ProxyTypes.NGINX_INCLUDE_DEPTH) continue
				for (const file of await this.glob(directive.args[0].startsWith('/') ? directive.args[0] : posix.join(base, directive.args[0]))) {
					result.push(...await this.load(file, base, depth + 1, state) ?? [])
				}
			} else if (directive.block) {
				result.push({ ...directive, block: await this.expand(directive.block, base, depth, state) })
			} else {
				result.push(directive)
			}
		}
		return result
	}

	/** Files matching a path whose segments may hold `*` and `?`; a path without them is taken as it is, so
	 *  a missing or unreadable one is still reported when read. */
	private async glob(pattern: string): Promise<string[]> {
		if (!/[*?]/.test(pattern)) return [pattern]
		let paths = ['/']
		for (const segment of pattern.split('/').filter(Boolean)) {
			const next: string[] = []
			if (/[*?]/.test(segment)) {
				const regex = new RegExp(`^${segment.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')}$`)
				for (const dir of paths) for (const name of await this.fs.list(dir)) if (regex.test(name)) next.push(join(dir, name))
			} else {
				for (const dir of paths) next.push(join(dir, segment))
			}
			paths = next
		}
		const files: string[] = []
		for (const path of paths.slice(0, ProxyTypes.NGINX_MAX_FILES)) {
			if ((await this.fs.statIfPossible(path))?.isFile()) files.push(path)
		}
		return files.sort()
	}

	tokenize(text: string): ProxyTypes.Token[] {
		const tokens: ProxyTypes.Token[] = []
		let line = 1
		let i = 0
		while (i < text.length) {
			const char = text[i]
			if (char === '\n') { line++; i++ } else if (/\s/.test(char)) i++
			else if (char === '#') { while (i < text.length && text[i] !== '\n') i++ }
			else if (char === '{' || char === '}' || char === ';') { tokens.push({ value: char, line, quoted: false }); i++ }
			else if (char === '"' || char === '\'') {
				const start = line
				let value = ''
				i++
				while (i < text.length && text[i] !== char) {
					if (text[i] === '\\' && i + 1 < text.length) i++
					if (text[i] === '\n') line++
					value += text[i++]
				}
				i++
				tokens.push({ value, line: start, quoted: true })
			} else {
				let value = ''
				while (i < text.length && !/[\s;]/.test(text[i]) && !(text[i] === '{' && !value.endsWith('$')) && text[i] !== '}') {
					if (text[i] === '{') { while (i < text.length && text[i] !== '}') value += text[i++] }
					value += text[i++]
				}
				if (value === '') i++
				else tokens.push({ value, line, quoted: false })
			}
		}
		return tokens
	}

	private parse(tokens: ProxyTypes.Token[], file: string): ProxyTypes.Directive[] {
		let position = 0
		const block = (): ProxyTypes.Directive[] => {
			const directives: ProxyTypes.Directive[] = []
			while (position < tokens.length) {
				const first = tokens[position]
				if (!first.quoted && first.value === '}') { position++; return directives }
				if (!first.quoted && (first.value === ';' || first.value === '{')) { position++; continue }
				const args: string[] = []
				position++
				while (position < tokens.length && (tokens[position].quoted || !['{', '}', ';'].includes(tokens[position].value))) args.push(tokens[position++].value)
				const end = tokens[position]
				position++
				if (end && !end.quoted && end.value === '{') directives.push({ name: first.value, args, line: first.line, file, block: block() })
				else {
					directives.push({ name: first.value, args, line: first.line, file, block: null })
					if (end && !end.quoted && end.value === '}') return directives
				}
			}
			return directives
		}
		return block()
	}

	private analyze(root: ProxyTypes.Directive[]): Omit<ProxyTypes.NginxConfig, 'files' | 'unreadableFiles'> {
		const find = (directives: ProxyTypes.Directive[], name: string) => directives.find((d) => d.name === name)
		const toInt = (value: string | undefined): number | null => value !== undefined && /^\d+$/.test(value) ? Number(value) : null
		const events = find(root, 'events')?.block ?? []
		const http = find(root, 'http')?.block ?? []
		const processes = find(root, 'worker_processes')?.args[0]

		const errorLogs: string[] = []
		const collect = (directives: ProxyTypes.Directive[]) => {
			for (const directive of directives) {
				const target = directive.name === 'error_log' ? directive.args[0] : undefined
				if (target?.startsWith('/') && !errorLogs.includes(target)) errorLogs.push(target)
			}
		}
		collect(root)
		collect(http)

		const ports = new Set<number>()
		const servers: SecurityAudit.TlsServer[] = []
		const httpHttp2 = this.http2Directive(http)
		for (const server of http.filter((d) => d.name === 'server' && d.block)) {
			const body = server.block ?? []
			collect(body)
			const listens = body.filter((d) => d.name === 'listen')
			for (const listen of listens) {
				const port = this.listenPort(listen.args[0])
				if (port !== null) ports.add(port)
			}
			if (listens.length === 0) ports.add(80)
			const tls = listens.filter((d) => d.args.includes('ssl'))
			if (tls.length === 0) continue
			const enabled = this.http2Directive(body) ?? httpHttp2 ?? false
			const withHttp2 = (listen: ProxyTypes.Directive) => enabled || listen.args.includes('http2')
			const representative = tls.find((listen) => !withHttp2(listen)) ?? tls[0]
			servers.push({
				names: body.filter((d) => d.name === 'server_name').flatMap((d) => d.args),
				listen: representative.args.join(' '),
				file: representative.file,
				line: representative.line,
				http2: tls.every(withHttp2),
			})
		}

		return {
			workerProcesses: processes === 'auto' ? os.cpus().length : toInt(processes) ?? ProxyTypes.NGINX_DEFAULT_WORKER_PROCESSES,
			workerConnections: toInt(find(events, 'worker_connections')?.args[0]) ?? ProxyTypes.NGINX_DEFAULT_WORKER_CONNECTIONS,
			workerRlimitNofile: toInt(find(root, 'worker_rlimit_nofile')?.args[0]),
			errorLogs: errorLogs.length ? errorLogs : [ProxyTypes.NGINX_DEFAULT_ERROR_LOG],
			listenPorts: [...new Set([...ProxyTypes.NGINX_DEFAULT_PORTS, ...ports])].sort((a, b) => a - b),
			servers,
		}
	}

	private http2Directive(directives: ProxyTypes.Directive[]): boolean | null {
		const value = directives.filter((d) => d.name === 'http2').at(-1)?.args[0]
		return value === 'on' ? true : value === 'off' ? false : null
	}

	/** `80`, `*:80`, `127.0.0.1:80`, `[::]:443`; an address without a port listens on 80, a socket path on none. */
	private listenPort(value: string | undefined): number | null {
		if (!value || value.startsWith('unix:')) return null
		const port = /(?:^|:)(\d{1,5})$/.exec(value)?.[1]
		if (port) return Number(port)
		return /^[\d.]+$|^\[.*\]$|^\*$/.test(value) ? 80 : null
	}
}
