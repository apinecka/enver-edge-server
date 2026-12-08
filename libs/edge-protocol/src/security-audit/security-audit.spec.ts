import { SecurityAudit } from './security-audit'

describe('SecurityAudit proxy cursors', () => {
	it.each([
		'nginx-log:1234:5678',
		'k8s-log:2026-12-08T11:00:00Z',
		'k8s-log:2026-12-08T11:00:00.123456789Z',
	])('accepts %s', (cursor) => {
		expect(SecurityAudit.isValidProxyCursor(cursor)).toBe(true)
	})

	it.each([
		'nginx-log:abc:1',
		'nginx-log:1',
		'auth-log:1:2',
		'k8s-log:2026-12-08T11:00:00+02:00',
		'k8s-log:yesterday',
		'$(reboot)',
		`nginx-log:1:${'9'.repeat(300)}`,
		42,
		null,
	])('rejects %p', (cursor) => {
		expect(SecurityAudit.isValidProxyCursor(cursor)).toBe(false)
	})

	it('keeps the journal and auth-log cursors apart from the proxy ones', () => {
		expect(SecurityAudit.isValidCursor('nginx-log:1:2')).toBe(false)
		expect(SecurityAudit.isValidProxyCursor('auth-log:1:2')).toBe(false)
	})
})
