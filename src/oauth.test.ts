import { describe, it, expect, vi } from 'vitest'
import { OAuthClient } from './oauth.js'

function mockSessionStorage() {
  const m = new Map<string, string>()
  ;(globalThis as unknown as { sessionStorage: unknown }).sessionStorage = {
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => m.set(k, v),
    removeItem: (k: string) => m.delete(k),
  }
  return m
}

const discoveryDoc = {
  issuer: 'https://iss',
  authorization_endpoint: 'https://iss/authorize',
  token_endpoint: 'https://iss/token',
  jwks_uri: 'https://iss/jwks',
  userinfo_endpoint: 'https://iss/userinfo',
}

describe('OAuthClient', () => {
  it('cookie mode sends X-Token-Delivery: cookie + credentials:include on the token exchange', async () => {
    const store = mockSessionStorage()
    store.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/home' }))

    const calls: { url: string; init: RequestInit }[] = []
    const fetchFn = vi.fn(async (url: string, init: RequestInit = {}) => {
      if (String(url).includes('.well-known')) return new Response(JSON.stringify(discoveryDoc), { status: 200 })
      calls.push({ url: String(url), init })
      return new Response('{}', { status: 200 })
    }) as unknown as typeof fetch

    const client = new OAuthClient({
      issuer: 'https://iss',
      clientId: 'c',
      redirectUri: 'https://app/cb',
      tokenDelivery: 'cookie',
      fetch: fetchFn,
    })
    const r = await client.handleCallback('https://app/cb?code=abc&state=S')

    expect(r.returnTo).toBe('/home')
    const tokenCall = calls.find((c) => c.url.includes('/token'))
    expect(tokenCall).toBeDefined()
    expect(tokenCall?.init.credentials).toBe('include')
    expect((tokenCall?.init.headers as Record<string, string>)['X-Token-Delivery']).toBe('cookie')
    // cookie mode holds no token client-side
    expect(await client.getAccessToken()).toBeNull()
  })

  it('rejects a state mismatch (CSRF) before contacting the server', async () => {
    const store = mockSessionStorage()
    store.set('maintainerd.oauth.tx', JSON.stringify({ state: 'GOOD', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const fetchFn = (async () => new Response(JSON.stringify(discoveryDoc), { status: 200 })) as unknown as typeof fetch
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', fetch: fetchFn })
    await expect(client.handleCallback('https://app/cb?code=abc&state=EVIL')).rejects.toThrow(/state/)
  })

  it('surfaces an authorization error param', async () => {
    mockSessionStorage()
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb' })
    await expect(client.handleCallback('https://app/cb?error=access_denied')).rejects.toThrow(/access_denied/)
  })
})
