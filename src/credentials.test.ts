import { describe, it, expect, vi } from 'vitest'
import { staticToken, anonymous, clientCredentials, privateKeyJwt } from './credentials.js'
import { base64UrlDecodeToString } from './base64url.js'

async function pkcs8Pem(): Promise<string> {
  const kp = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey))
  let bin = ''
  for (const b of der) bin += String.fromCharCode(b)
  const b64 = (btoa(bin).match(/.{1,64}/g) ?? []).join('\n')
  return `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----`
}

describe('credentials', () => {
  it('staticToken and anonymous', async () => {
    expect(await staticToken('t').token()).toBe('t')
    expect(await anonymous.token()).toBeNull()
  })

  it('clientCredentials posts the grant and caches the token', async () => {
    const f = vi.fn(async () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 3600 }), { status: 200 })) as unknown as typeof fetch
    const c = clientCredentials({ tokenEndpoint: 'https://t', clientId: 'c', clientSecret: 's', audience: 'a', scopes: ['x'], fetch: f })
    expect(await c.token()).toBe('AT')
    expect(await c.token()).toBe('AT') // served from cache
    const mock = (f as unknown as { mock: { calls: [string, RequestInit][] } }).mock
    expect(mock.calls).toHaveLength(1)
    const body = mock.calls[0]?.[1].body as string
    expect(body).toContain('grant_type=client_credentials')
    expect(body).toContain('client_secret=s')
    expect(body).toContain('scope=x')
  })

  it('privateKeyJwt signs a valid RFC 7523 client assertion', async () => {
    const pem = await pkcs8Pem()
    let assertion = ''
    let clientId: string | null = null
    const f = vi.fn(async (_u: string, init: RequestInit) => {
      const form = new URLSearchParams(init.body as string)
      assertion = form.get('client_assertion') ?? ''
      clientId = form.get('client_id') // ECO-004: auth refuses the request without it
      return new Response(JSON.stringify({ access_token: 'AT', expires_in: 60 }), { status: 200 })
    }) as unknown as typeof fetch
    const c = privateKeyJwt({ tokenEndpoint: 'https://iss/token', clientId: 'cid', privateKeyPkcs8Pem: pem, keyId: 'k1', fetch: f })
    expect(await c.token()).toBe('AT')
    expect(clientId).toBe('cid')

    const [h, p] = assertion.split('.')
    expect(JSON.parse(base64UrlDecodeToString(h as string)).kid).toBe('k1')
    const claims = JSON.parse(base64UrlDecodeToString(p as string))
    expect(claims.iss).toBe('cid')
    expect(claims.sub).toBe('cid')
    expect(claims.aud).toBe('https://iss/token')
    expect(typeof claims.exp).toBe('number')
  })

  it('propagates a token-endpoint error', async () => {
    const f = (async () => new Response(JSON.stringify({ error: 'invalid_client' }), { status: 401 })) as unknown as typeof fetch
    await expect(clientCredentials({ tokenEndpoint: 't', clientId: 'c', clientSecret: 's', fetch: f }).token()).rejects.toThrow(/invalid_client/)
  })
})
