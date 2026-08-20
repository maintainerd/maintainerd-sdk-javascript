import { describe, it, expect } from 'vitest'
import { TokenVerifier } from './verify.js'
import { base64UrlEncode, base64UrlEncodeString } from './base64url.js'

async function keyAndJwks() {
  const kp = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  const jwk = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as Record<string, unknown>
  jwk.kid = 'test-kid'
  jwk.use = 'sig'
  jwk.alg = 'RS256'
  return { key: kp.privateKey, jwks: { keys: [jwk] } }
}

async function sign(key: CryptoKey, payload: Record<string, unknown>, header: Record<string, unknown> = {}) {
  const h = { alg: 'RS256', typ: 'JWT', kid: 'test-kid', ...header }
  const input = `${base64UrlEncodeString(JSON.stringify(h))}.${base64UrlEncodeString(JSON.stringify(payload))}`
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, new TextEncoder().encode(input))
  return `${input}.${base64UrlEncode(new Uint8Array(sig))}`
}

const fetchJwks = (jwks: unknown): typeof fetch =>
  (async () => new Response(JSON.stringify(jwks), { status: 200 })) as unknown as typeof fetch

describe('TokenVerifier', () => {
  const now = () => Math.floor(Date.now() / 1000)

  it('verifies a valid RS256 token and extracts claims', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', tenant: 't1', scope: 'core:admin core:read', iss: 'https://iss', aud: 'api1', exp: now() + 60 })
    const v = new TokenVerifier({ jwksUri: 'https://jwks', issuer: 'https://iss', audience: 'api1', fetch: fetchJwks(jwks) })
    const r = await v.verify(token)
    expect(r.subject).toBe('u1')
    expect(r.tenant).toBe('t1')
    expect(r.scopes).toEqual(['core:admin', 'core:read'])
  })

  it('rejects a tampered payload (signature no longer matches)', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', exp: now() + 60 })
    const [h, , s] = token.split('.')
    const forged = `${h}.${base64UrlEncodeString(JSON.stringify({ sub: 'admin', exp: now() + 60 }))}.${s}`
    const v = new TokenVerifier({ jwksUri: 'https://jwks', fetch: fetchJwks(jwks) })
    await expect(v.verify(forged)).rejects.toThrow(/signature/)
  })

  it('rejects alg=none (alg confusion)', async () => {
    const { jwks } = await keyAndJwks()
    const header = base64UrlEncodeString(JSON.stringify({ alg: 'none', typ: 'JWT' }))
    const payload = base64UrlEncodeString(JSON.stringify({ sub: 'u1', exp: now() + 60 }))
    const v = new TokenVerifier({ jwksUri: 'https://jwks', fetch: fetchJwks(jwks) })
    await expect(v.verify(`${header}.${payload}.`)).rejects.toThrow(/alg/)
  })

  it('rejects an expired token (beyond leeway)', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', exp: now() - 120 })
    const v = new TokenVerifier({ jwksUri: 'https://jwks', leewaySeconds: 30, fetch: fetchJwks(jwks) })
    await expect(v.verify(token)).rejects.toThrow(/expired/)
  })

  it('rejects a wrong audience and a wrong issuer', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', iss: 'https://iss', aud: 'api1', exp: now() + 60 })
    await expect(
      new TokenVerifier({ jwksUri: 'x', issuer: 'https://iss', audience: 'other', fetch: fetchJwks(jwks) }).verify(token),
    ).rejects.toThrow(/audience/)
    await expect(
      new TokenVerifier({ jwksUri: 'x', issuer: 'https://other', audience: 'api1', fetch: fetchJwks(jwks) }).verify(token),
    ).rejects.toThrow(/issuer/)
  })

  it('accepts an array audience containing the expected value', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', aud: ['other', 'api1'], exp: now() + 60 })
    const r = await new TokenVerifier({ jwksUri: 'x', audience: 'api1', fetch: fetchJwks(jwks) }).verify(token)
    expect(r.subject).toBe('u1')
  })

  it('rejects a token with no audience when one is required', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', exp: now() + 60 }) // no aud claim
    await expect(
      new TokenVerifier({ jwksUri: 'x', audience: 'api1', fetch: fetchJwks(jwks) }).verify(token),
    ).rejects.toThrow(/audience/)
  })

  it('rejects a malformed JWT', async () => {
    const { jwks } = await keyAndJwks()
    await expect(new TokenVerifier({ jwksUri: 'x', fetch: fetchJwks(jwks) }).verify('a.b')).rejects.toThrow(/malformed/)
  })

  it('throws when the JWKS cannot be fetched, and when no key matches the kid', async () => {
    const { key } = await keyAndJwks()
    const token = await sign(key, { sub: 'u1', exp: now() + 60 })
    await expect(
      new TokenVerifier({ jwksUri: 'x', fetch: (async () => new Response('', { status: 500 })) as unknown as typeof fetch }).verify(token),
    ).rejects.toThrow(/JWKS fetch failed/)
    await expect(
      new TokenVerifier({ jwksUri: 'x', fetch: fetchJwks({ keys: [] }) }).verify(token),
    ).rejects.toThrow(/no matching JWK/)
  })
})
