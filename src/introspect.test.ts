import { describe, it, expect, vi } from 'vitest'
import { introspect, revoke } from './introspect.js'

describe('introspect', () => {
  it('posts the token and returns the result', async () => {
    const f = vi.fn(async () => new Response(JSON.stringify({ active: true, sub: 'u1' }), { status: 200 })) as unknown as typeof fetch
    const r = await introspect('TK', { introspectionEndpoint: 'https://i', clientId: 'c', clientSecret: 's', fetch: f })
    expect(r.active).toBe(true)
    const body = (f as unknown as { mock: { calls: [string, RequestInit][] } }).mock.calls[0]?.[1].body as string
    expect(body).toContain('token=TK')
    expect(body).toContain('client_secret=s')
  })

  it('throws on a non-200 response', async () => {
    const f = (async () => new Response('', { status: 500 })) as unknown as typeof fetch
    await expect(introspect('t', { introspectionEndpoint: 'i', clientId: 'c', fetch: f })).rejects.toThrow(/introspection failed/)
  })
})

describe('revoke', () => {
  it('posts the token with a type hint', async () => {
    const f = vi.fn(async () => new Response('', { status: 200 })) as unknown as typeof fetch
    await revoke('TK', 'refresh_token', { revocationEndpoint: 'https://r', clientId: 'c', fetch: f })
    const body = (f as unknown as { mock: { calls: [string, RequestInit][] } }).mock.calls[0]?.[1].body as string
    expect(body).toContain('token=TK')
    expect(body).toContain('token_type_hint=refresh_token')
  })

  it('throws on a non-200 response', async () => {
    const f = (async () => new Response('', { status: 500 })) as unknown as typeof fetch
    await expect(revoke('t', undefined, { revocationEndpoint: 'r', clientId: 'c', fetch: f })).rejects.toThrow(/revocation failed/)
  })
})
