import { describe, it, expect, vi } from 'vitest'
import { discover } from './discovery.js'

const doc = {
  issuer: 'https://iss',
  authorization_endpoint: 'https://iss/authorize',
  token_endpoint: 'https://iss/token',
  jwks_uri: 'https://iss/jwks',
}

describe('discover', () => {
  it('fetches the well-known document and strips a trailing slash', async () => {
    const f = vi.fn(async () => new Response(JSON.stringify(doc), { status: 200 })) as unknown as typeof fetch
    const p = await discover('https://iss/', f)
    expect(p.issuer).toBe('https://iss')
    expect((f as unknown as { mock: { calls: unknown[][] } }).mock.calls[0]?.[0]).toBe(
      'https://iss/.well-known/openid-configuration',
    )
  })

  it('throws on an empty issuer', async () => {
    await expect(discover('  ')).rejects.toThrow(/issuer is required/)
  })

  it('throws on a non-200 response', async () => {
    const f = (async () => new Response('', { status: 404 })) as unknown as typeof fetch
    await expect(discover('https://iss', f)).rejects.toThrow(/discovery failed/)
  })

  // ECO-025: the hosted login UI host is not the issuer.
  it('throws an issuer mismatch naming the real issuer', async () => {
    const f = (async () => new Response(JSON.stringify({ ...doc, issuer: 'https://identity-api.example' }), { status: 200 })) as unknown as typeof fetch
    await expect(discover('https://identity.example', f)).rejects.toThrow(
      /issuer mismatch: configured https:\/\/identity\.example, discovery says https:\/\/identity-api\.example/,
    )
  })

  it('throws a targeted error when the issuer URL serves HTML (the login app)', async () => {
    const f = (async () => new Response('<!doctype html><html></html>', { status: 200, headers: { 'Content-Type': 'text/html' } })) as unknown as typeof fetch
    await expect(discover('https://identity.example', f)).rejects.toThrow(/not the issuer/)
  })
})
