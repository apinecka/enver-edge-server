import { appendFile, mkdir, mkdtemp, rename, rm, stat, writeFile } from 'fs/promises'
import { tmpdir } from 'os'
import { join } from 'path'

import { HostFs } from '../security-audit/host-fs'
import { NginxLogReader } from './nginx-log.reader'
import { ProxyTypes } from './proxy.types'
import { ProxyErrorCounter } from './proxy-error-counter'

const LOG = '/var/log/nginx/error.log'
const local = (y: number, mo: number, d: number, h: number, mi: number, s: number) => new Date(y, mo - 1, d, h, mi, s)
const NOW = local(2026, 12, 8, 12, 0, 0)

const emfile = (stamp: string) => `${stamp} [crit] 100#100: *7 accept4() failed (24: Too many open files) while accepting new connection on 0.0.0.0:443\n`
const enfile = (stamp: string) => `${stamp} [crit] 100#100: *8 open() "/x" failed (23: Too many open files in system), client: 192.0.2.7, server: a\n`
const exhausted = (stamp: string) => `${stamp} [alert] 100#100: 1024 worker_connections are not enough\n`
const noise = (stamp: string) => `${stamp} [error] 100#100: *9 connect() failed (111: Connection refused) while connecting to upstream, client: 192.0.2.8\n`

describe('NginxLogReader', () => {
	let root: string
	let reader: NginxLogReader

	beforeEach(async () => {
		root = await mkdtemp(join(tmpdir(), 'enver-nginx-log-'))
		await mkdir(join(root, 'var/log/nginx'), { recursive: true })
		reader = new NginxLogReader(new HostFs(root), new ProxyErrorCounter())
	})
	afterEach(async () => {
		await rm(root, { recursive: true, force: true })
	})

	const path = () => join(root, LOG)

	it('counts the three error kinds of the last 24 hours without a cursor, ignoring the rest', async () => {
		await writeFile(path(), [
			emfile('2026/12/06 10:00:00'),
			emfile('2026/12/08 09:00:00'),
			emfile('2026/12/08 09:30:00'),
			enfile('2026/12/08 10:00:00'),
			exhausted('2026/12/08 11:00:00'),
			noise('2026/12/08 11:30:00'),
		].join(''))

		const errors = await reader.read(LOG, null, NOW)

		expect(errors).toEqual({
			cursor: `nginx-log:${(await stat(path())).ino}:${(await stat(path())).size}`,
			windowStart: local(2026, 12, 7, 12, 0, 0).toISOString(),
			tooManyOpenFiles: 2,
			fileTableOverflow: 1,
			workerConnectionsExhausted: 1,
			firstAt: local(2026, 12, 8, 9, 0, 0).toISOString(),
			lastAt: local(2026, 12, 8, 11, 0, 0).toISOString(),
			truncated: false,
		})
	})

	it('never keeps a line or an address', async () => {
		await writeFile(path(), enfile('2026/12/08 10:00:00'))
		expect(JSON.stringify(await reader.read(LOG, null, NOW))).not.toContain('192.0.2')
	})

	it('continues from the cursor\'s offset in the same file, counting only what came after', async () => {
		await writeFile(path(), emfile('2026/12/08 09:00:00'))
		const first = await reader.read(LOG, null, NOW)
		await appendFile(path(), emfile('2026/12/08 11:00:00') + noise('2026/12/08 11:01:00'))

		const second = await reader.read(LOG, first.cursor, NOW)

		expect(second).toEqual(expect.objectContaining({ tooManyOpenFiles: 1, windowStart: null }))
		expect((await reader.read(LOG, second.cursor, NOW)).tooManyOpenFiles).toBe(0)
	})

	it('reads a rotated file from its start', async () => {
		await writeFile(path(), emfile('2026/12/08 09:00:00') + emfile('2026/12/08 09:01:00'))
		const first = await reader.read(LOG, null, NOW)
		await rename(path(), `${path()}.1`)
		await writeFile(path(), exhausted('2026/12/08 11:00:00'))

		const second = await reader.read(LOG, first.cursor, NOW)

		expect(second).toEqual(expect.objectContaining({ tooManyOpenFiles: 0, workerConnectionsExhausted: 1, windowStart: null }))
	})

	it('reads a truncated file again from the start', async () => {
		await writeFile(path(), emfile('2026/12/08 09:00:00').repeat(5))
		const first = await reader.read(LOG, null, NOW)
		await writeFile(path(), exhausted('2026/12/08 11:00:00'))
		expect((await reader.read(LOG, first.cursor, NOW)).workerConnectionsExhausted).toBe(1)
	})

	it('does not count a line that is still being written', async () => {
		await writeFile(path(), emfile('2026/12/08 09:00:00') + '2026/12/08 09:00:01 [crit] 1#1: accept4() failed (24: Too many')
		const errors = await reader.read(LOG, null, NOW)
		expect(errors.tooManyOpenFiles).toBe(1)
		expect(errors.cursor?.split(':')[2]).toBe(String(emfile('2026/12/08 09:00:00').length))
	})

	it('stops at the byte cap, flags it, and continues from there', async () => {
		const line = emfile('2026/12/08 09:00:00')
		const cap = Math.floor(line.length * 3.5)
		const small = new NginxLogReader(new HostFs(root), new ProxyErrorCounter())
		const original = ProxyTypes.ERROR_LOG_MAX_BYTES
		Object.defineProperty(ProxyTypes, 'ERROR_LOG_MAX_BYTES', { value: cap, configurable: true })
		try {
			await writeFile(path(), line.repeat(6))
			const first = await small.read(LOG, `nginx-log:${(await stat(path())).ino}:0`, NOW)
			expect(first).toEqual(expect.objectContaining({ tooManyOpenFiles: 3, truncated: true }))
			const second = await small.read(LOG, first.cursor, NOW)
			expect(second).toEqual(expect.objectContaining({ tooManyOpenFiles: 3, truncated: false }))
		} finally {
			Object.defineProperty(ProxyTypes, 'ERROR_LOG_MAX_BYTES', { value: original, configurable: true })
		}
	})

	it('ignores a cursor that doesn\'t fit its pattern and reads the window', async () => {
		await writeFile(path(), emfile('2026/12/06 10:00:00') + emfile('2026/12/08 09:00:00'))
		const errors = await reader.read(LOG, 'nginx-log:abc', NOW)
		expect(errors).toEqual(expect.objectContaining({ tooManyOpenFiles: 1, windowStart: expect.any(String) }))
	})

	it('throws when the log doesn\'t exist', async () => {
		await expect(reader.read('/var/log/nginx/nope.log', null, NOW)).rejects.toThrow('doesn\'t exist')
	})
})
