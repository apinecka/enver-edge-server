import { ProxyCapacity } from './proxy-capacity'

describe('ProxyCapacity', () => {
	const capacity = new ProxyCapacity()

	it('multiplies the workers by the lower of worker_connections and the descriptor limit', () => {
		expect(capacity.nginx(4, 1024, 65535)).toBe(4096)
		expect(capacity.nginx(2, 16384, 1024)).toBe(2048)
	})

	it('leaves the descriptor limit out when it is unknown', () => {
		expect(capacity.nginx(2, 768, null)).toBe(1536)
	})

	it('is null without the workers or their connections, never a guess', () => {
		expect(capacity.nginx(null, 768, 1024)).toBeNull()
		expect(capacity.nginx(2, null, 1024)).toBeNull()
		expect(capacity.traefik(null)).toBeNull()
	})

	it('gives Traefik one descriptor per connection', () => {
		expect(capacity.traefik(1_048_576)).toBe(1_048_576)
	})
})
