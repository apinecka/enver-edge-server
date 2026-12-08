import { mkdir, mkdtemp, rm, writeFile } from 'fs/promises'
import * as os from 'os'
import { dirname, join } from 'path'

import { HostFs } from '../security-audit/host-fs'
import { NginxConfigParser } from './nginx-config.parser'

describe('NginxConfigParser', () => {
	let root: string
	let parser: NginxConfigParser

	async function file(path: string, content: string) {
		await mkdir(join(root, dirname(path)), { recursive: true })
		await writeFile(join(root, path), content)
	}

	beforeEach(async () => {
		root = await mkdtemp(join(os.tmpdir(), 'enver-nginx-'))
		parser = new NginxConfigParser(new HostFs(root))
	})
	afterEach(async () => {
		await rm(root, { recursive: true, force: true })
	})

	it('reads the workers, descriptors and error log of the main context', async () => {
		await file('etc/nginx/nginx.conf', `
			user www-data;
			worker_processes 4; # four
			worker_rlimit_nofile 20000;
			error_log /var/log/nginx/main-error.log warn;
			events { worker_connections 2048; }
			http { error_log "/var/log/nginx/http.log"; }
		`)
		await expect(parser.read()).resolves.toEqual(expect.objectContaining({
			workerProcesses: 4,
			workerConnections: 2048,
			workerRlimitNofile: 20000,
			errorLogs: ['/var/log/nginx/main-error.log', '/var/log/nginx/http.log'],
		}))
	})

	it('uses nginx\'s defaults for what the config leaves out, and the CPU count for auto', async () => {
		await file('etc/nginx/nginx.conf', 'http {}')
		await expect(parser.read()).resolves.toEqual(expect.objectContaining({
			workerProcesses: 1, workerConnections: 512, workerRlimitNofile: null, errorLogs: ['/var/log/nginx/error.log'],
		}))
		await file('etc/nginx/nginx.conf', 'worker_processes auto; events { worker_connections 768; }')
		await expect(parser.read()).resolves.toEqual(expect.objectContaining({ workerProcesses: os.cpus().length, workerConnections: 768 }))
	})

	it('follows includes with globs relative to /etc/nginx, and lists the ones it can\'t read', async () => {
		await file('etc/nginx/nginx.conf', `
			events { worker_connections 1024; include /etc/nginx/events.d/*.conf; }
			http {
				include mime.types;
				include conf.d/*.conf;
				include sites-enabled/*;
				include missing/*.conf;
			}
		`)
		await file('etc/nginx/mime.types', 'types { text/html html; }')
		await file('etc/nginx/events.d/a.conf', 'worker_connections 4096;')
		await file('etc/nginx/conf.d/a.conf', 'server { listen 8080; server_name a.example.com; }')
		await file('etc/nginx/sites-enabled/site', 'server { listen 443 ssl; server_name b.example.com; }')
		const config = await parser.read()
		expect(config?.workerConnections).toBe(1024)
		expect(config?.listenPorts).toEqual([80, 443, 8080])
		expect(config?.servers).toEqual([expect.objectContaining({ names: ['b.example.com'], file: '/etc/nginx/sites-enabled/site' })])
		expect(config?.files.map((f) => f.path)).toEqual(expect.arrayContaining(['/etc/nginx/nginx.conf', '/etc/nginx/conf.d/a.conf']))
		expect(config?.unreadableFiles).toEqual([])
	})

	it('reports an include that exists but can\'t be read', async () => {
		await file('etc/nginx/nginx.conf', 'http { include /etc/nginx/secret.conf; }')
		await mkdir(join(root, 'etc/nginx/secret.conf'))
		await expect(parser.read()).resolves.toEqual(expect.objectContaining({ unreadableFiles: ['/etc/nginx/secret.conf'] }))
	})

	it('is null without a main file', async () => {
		await expect(parser.read()).resolves.toBeNull()
	})

	it('records every TLS server with its file and line, and whether it has HTTP/2', async () => {
		await file('etc/nginx/nginx.conf', `http {
  include conf.d/*.conf;
}`)
		await file('etc/nginx/conf.d/web.conf', `server {
  listen 443 ssl http2;
  listen [::]:443 ssl http2;
  server_name web.example.com www.example.com;
}

server {
  server_name plain.example.com;
  listen 80;
  listen 443 ssl;
  listen [::]:443 ssl;
}
# commented: server { listen 9443 ssl; }
server { listen 8443 "ssl"; server_name 'quoted.example.com'; http2 on; }
`)
		const config = await parser.read()
		expect(config?.servers).toEqual([
			{ names: ['web.example.com', 'www.example.com'], listen: '443 ssl http2', file: '/etc/nginx/conf.d/web.conf', line: 2, http2: true },
			{ names: ['plain.example.com'], listen: '443 ssl', file: '/etc/nginx/conf.d/web.conf', line: 10, http2: false },
			{ names: ['quoted.example.com'], listen: '8443 ssl', file: '/etc/nginx/conf.d/web.conf', line: 14, http2: true },
		])
		expect(config?.listenPorts).toEqual([80, 443, 8443])
	})

	it('lets a server\'s http2 directive override the http block\'s', async () => {
		await file('etc/nginx/nginx.conf', `http {
  http2 on;
  server { listen 443 ssl; server_name inherits.example.com; }
  server { listen 443 ssl; server_name off.example.com; http2 off; }
  server { listen 443 ssl http2; server_name flag.example.com; }
}`)
		const servers = (await parser.read())?.servers
		expect(servers?.map((s) => [s.names[0], s.http2])).toEqual([['inherits.example.com', true], ['off.example.com', false], ['flag.example.com', true]])
	})

	it('keeps quoted braces and variables inside words', () => {
		const tokens = parser.tokenize('set $x "a;{b}"; log_format f \'$a ${b}\'; map $uri ${c} {}')
		expect(tokens.map((t) => t.value)).toEqual(['set', '$x', 'a;{b}', ';', 'log_format', 'f', '$a ${b}', ';', 'map', '$uri', '${c}', '{', '}'])
	})
})
