import { describe, it, expect } from 'vitest'
import { TokenVerifier } from './verify.js'
import { base64UrlEncode, base64UrlEncodeString } from './base64url.js'

const ISS = 'https://iss'
const AUD = 'api1'

async function keyAndJwks() {
  const kp = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  const jwk = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as Record<string, unknown>
  jwk.kid = 'test-kid'
  jwk.use = 'sig'
  delete jwk.alg // auth's JWKS has no alg: a tenant may sign RS256 or PS256 with it (TOK-011)
  // The same RSA key re-imported for RSA-PSS, so PS256 tokens verify against that JWK.
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey)
  const psKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign'])
  return { key: kp.privateKey, psKey, jwks: { keys: [jwk] } }
}

async function sign(key: CryptoKey, payload: Record<string, unknown>, header: Record<string, unknown> = {}) {
  const h = { alg: 'RS256', typ: 'at+jwt', kid: 'test-kid', ...header }
  const input = `${base64UrlEncodeString(JSON.stringify(h))}.${base64UrlEncodeString(JSON.stringify(payload))}`
  const algo = h.alg === 'PS256' ? { name: 'RSA-PSS', saltLength: 32 } : h.alg === 'ES256' ? { name: 'ECDSA', hash: 'SHA-256' } : { name: 'RSASSA-PKCS1-v1_5' }
  const sig = await crypto.subtle.sign(algo, key, new TextEncoder().encode(input))
  return `${input}.${base64UrlEncode(new Uint8Array(sig))}`
}

const now = () => Math.floor(Date.now() / 1000)

// Mirrors what maintainerd-auth mints for an access token.
const access = (extra: Record<string, unknown> = {}) => ({
  sub: 'u1', iss: ISS, aud: AUD, iat: now(), nbf: now(), exp: now() + 60, token_type: 'access_token', ...extra,
})

const fetchJwks = (jwks: unknown): typeof fetch =>
  (async () => new Response(JSON.stringify(jwks), { status: 200 })) as unknown as typeof fetch

const verifier = (jwks: unknown, extra: Record<string, unknown> = {}) =>
  new TokenVerifier({ jwksUri: 'https://jwks', issuer: ISS, audience: AUD, fetch: fetchJwks(jwks), ...extra })

describe('TokenVerifier', () => {
  it('verifies a valid access token and maps the claims auth mints (ECO-008)', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, access({ tenant_id: 'tenant-uuid', scope: 'core:admin core:read', permissions: ['orders:write'] }))
    const r = await verifier(jwks).verify(token)
    expect(r.subject).toBe('u1')
    expect(r.tenant).toBe('tenant-uuid')
    expect(r.scopes).toEqual(['core:admin', 'core:read'])
    expect(r.permissions).toEqual(['orders:write'])
  })

  it('accepts PS256 signed with a key auth publishes without alg (TOK-011)', async () => {
    const { psKey, jwks } = await keyAndJwks()
    const r = await verifier(jwks).verify(await sign(psKey, access(), { alg: 'PS256' }))
    expect(r.subject).toBe('u1')
  })

  it('requires issuer and audience at construction (ECO-003)', () => {
    expect(() => new TokenVerifier({ jwksUri: 'x' } as never)).toThrow(/issuer and audience/)
    expect(() => new TokenVerifier({ jwksUri: 'x', issuer: ISS, audience: '' })).toThrow(/issuer and audience/)
  })

  it('rejects a token without exp (ECO-003)', async () => {
    const { key, jwks } = await keyAndJwks()
    await expect(verifier(jwks).verify(await sign(key, access({ exp: undefined })))).rejects.toThrow(/exp/)
  })

  it.each([
    ['refresh token', { token_type: 'refresh_token' }],
    ['id token', { token_type: 'id_token', nonce: 'n' }],
    ['logout token (no token_type)', { token_type: undefined, events: { 'http://schemas.openid.net/event/backchannel-logout': {} } }],
  ])('rejects a %s as an access token (ECO-009)', async (_name, extra) => {
    const { key, jwks } = await keyAndJwks()
    await expect(verifier(jwks).verify(await sign(key, access(extra)))).rejects.toThrow(/not an access token/)
  })

  it.each([
    ['JWT', false],
    [undefined, false],
    ['at+jwt', true],
    ['application/at+JWT', true],
  ])('requires the RFC 9068 typ at+jwt: typ %s (ECO-009)', async (typ, ok) => {
    const { key, jwks } = await keyAndJwks()
    const p = verifier(jwks).verify(await sign(key, access(), { typ }))
    if (ok) expect((await p).subject).toBe('u1')
    else await expect(p).rejects.toThrow(/not an access token/)
  })

  it('fetches the JWKS at most once per window for unknown kids (ECO-029)', async () => {
    const { key, jwks } = await keyAndJwks()
    let fetches = 0
    const v = verifier(null, {
      fetch: (async () => {
        fetches++
        return new Response(JSON.stringify(jwks), { status: 200 })
      }) as unknown as typeof fetch,
    })
    const forged = await Promise.all(Array.from({ length: 20 }, (_, i) => sign(key, access(), { kid: `random-${i}` })))
    await Promise.allSettled(forged.map((t) => v.verify(t)))
    await Promise.allSettled(forged.map((t) => v.verify(t)))
    expect(fetches).toBe(1)
    expect((await v.verify(await sign(key, access()))).subject).toBe('u1') // the known kid still verifies
  })

  it('verifyIdToken accepts an id token and refuses an access token', async () => {
    const { key, jwks } = await keyAndJwks()
    const v = verifier(jwks)
    expect((await v.verifyIdToken(await sign(key, access({ token_type: 'id_token' }), { typ: 'JWT' }))).subject).toBe('u1')
    await expect(v.verifyIdToken(await sign(key, access()))).rejects.toThrow(/not an ID token/)
  })

  it('rejects a tampered payload (signature no longer matches)', async () => {
    const { key, jwks } = await keyAndJwks()
    const token = await sign(key, access())
    const [h, , s] = token.split('.')
    const forged = `${h}.${base64UrlEncodeString(JSON.stringify(access({ sub: 'admin' })))}.${s}`
    await expect(verifier(jwks).verify(forged)).rejects.toThrow(/signature/)
  })

  it('rejects alg=none (alg confusion)', async () => {
    const { jwks } = await keyAndJwks()
    const header = base64UrlEncodeString(JSON.stringify({ alg: 'none', typ: 'at+jwt' }))
    const payload = base64UrlEncodeString(JSON.stringify(access()))
    await expect(verifier(jwks).verify(`${header}.${payload}.`)).rejects.toThrow(/alg/)
  })

  it('rejects an expired token (beyond leeway) and a not-yet-valid one', async () => {
    const { key, jwks } = await keyAndJwks()
    const v = verifier(jwks, { leewaySeconds: 30 })
    await expect(v.verify(await sign(key, access({ exp: now() - 120 })))).rejects.toThrow(/expired/)
    await expect(v.verify(await sign(key, access({ nbf: now() + 120 })))).rejects.toThrow(/not yet valid/)
  })

  it('rejects a wrong audience, a missing audience and a wrong issuer', async () => {
    const { key, jwks } = await keyAndJwks()
    await expect(verifier(jwks).verify(await sign(key, access({ aud: 'other' })))).rejects.toThrow(/audience/)
    await expect(verifier(jwks).verify(await sign(key, access({ aud: undefined })))).rejects.toThrow(/audience/)
    await expect(verifier(jwks).verify(await sign(key, access({ iss: 'https://other' })))).rejects.toThrow(/issuer/)
  })

  it('pins the tenant when expectedTenant is set, and accepts any when unset (MTN-002)', async () => {
    const { key, jwks } = await keyAndJwks()
    const pinned = verifier(jwks, { expectedTenant: 'tenant-a' })
    expect((await pinned.verify(await sign(key, access({ tenant_id: 'tenant-a' })))).tenant).toBe('tenant-a')
    await expect(pinned.verify(await sign(key, access({ tenant_id: 'tenant-b' })))).rejects.toThrow(/tenant mismatch/)
    await expect(pinned.verify(await sign(key, access()))).rejects.toThrow(/tenant mismatch/)
    await expect(pinned.verify(await sign(key, access({ tenant: 'tenant-a' })))).rejects.toThrow(/tenant mismatch/)
    expect((await verifier(jwks).verify(await sign(key, access({ tenant_id: 'tenant-b' })))).tenant).toBe('tenant-b')
    expect((await verifier(jwks).verify(await sign(key, access()))).subject).toBe('u1')
  })

  it('accepts an array audience containing the expected value', async () => {
    const { key, jwks } = await keyAndJwks()
    const r = await verifier(jwks).verify(await sign(key, access({ aud: ['other', AUD] })))
    expect(r.subject).toBe('u1')
  })

  it('rejects a malformed JWT', async () => {
    const { jwks } = await keyAndJwks()
    await expect(verifier(jwks).verify('a.b')).rejects.toThrow(/malformed/)
  })

  it('throws when the JWKS cannot be fetched, and when no key matches the kid', async () => {
    const { key } = await keyAndJwks()
    const token = await sign(key, access())
    await expect(
      verifier(null, { fetch: (async () => new Response('', { status: 500 })) as unknown as typeof fetch }).verify(token),
    ).rejects.toThrow(/JWKS fetch failed/)
    await expect(verifier({ keys: [] }).verify(token)).rejects.toThrow(/no matching JWK/)
  })
})

// ECO-033: RFC 9449 sender-constrained tokens.
describe('TokenVerifier DPoP', () => {
  const URL_ = 'https://api.example/orders'

  async function client() {
    const kp = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair
    const { kty, crv, x, y } = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as Record<string, string>
    const jwk = { kty, crv, x, y }
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({ crv, kty, x, y })))
    return { key: kp.privateKey, jwk, jkt: base64UrlEncode(new Uint8Array(digest)) }
  }

  async function proof(c: { key: CryptoKey; jwk: object }, token: string, method = 'GET', url = URL_) {
    const ath = base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))))
    return sign(c.key, { jti: crypto.randomUUID(), htm: method, htu: url, iat: now(), ath }, { alg: 'ES256', typ: 'dpop+jwt', jwk: c.jwk, kid: undefined })
  }

  it('refuses a DPoP-bound token presented as a plain Bearer', async () => {
    const { key, jwks } = await keyAndJwks()
    const c = await client()
    const token = await sign(key, access({ token_type: 'DPoP', cnf: { jkt: c.jkt } }))
    await expect(verifier(jwks).verify(token)).rejects.toThrow(/DPoP/)
  })

  it('accepts the bound token with a matching proof, once', async () => {
    const { key, jwks } = await keyAndJwks()
    const c = await client()
    const token = await sign(key, access({ token_type: 'DPoP', cnf: { jkt: c.jkt } }))
    const v = verifier(jwks)
    const p = await proof(c, token)
    expect((await v.verify(token, { proof: p, method: 'GET', url: `${URL_}?page=2` })).subject).toBe('u1')
    await expect(v.verify(token, { proof: p, method: 'GET', url: URL_ })).rejects.toThrow(/replayed/)
  })

  it('rejects a proof from another key, for another URL, or missing', async () => {
    const { key, jwks } = await keyAndJwks()
    const c = await client()
    const other = await client()
    const token = await sign(key, access({ token_type: 'DPoP', cnf: { jkt: c.jkt } }))
    const v = verifier(jwks)
    await expect(v.verify(token, { proof: await proof(other, token), method: 'GET', url: URL_ })).rejects.toThrow(/DPoP/)
    await expect(v.verify(token, { proof: await proof(c, token, 'GET', 'https://api.example/admin'), method: 'GET', url: URL_ })).rejects.toThrow(/DPoP/)
    await expect(v.verify(token, { proof: undefined, method: 'GET', url: URL_ })).rejects.toThrow(/DPoP/)
    await expect(v.verify(token, { proof: await proof(c, token, 'GET', 'not a url'), method: 'GET', url: URL_ })).rejects.toThrow(/htm\/htu/)
  })

  it('uses a shared replayCache so replicas refuse a proof another accepted', async () => {
    const { key, jwks } = await keyAndJwks()
    const c = await client()
    const token = await sign(key, access({ token_type: 'DPoP', cnf: { jkt: c.jkt } }))
    const seen = new Set<string>()
    const replayCache = { store: (id: string) => !seen.has(id) && !!seen.add(id) }
    const p = await proof(c, token)
    expect((await verifier(jwks, { replayCache }).verify(token, { proof: p, method: 'GET', url: URL_ })).subject).toBe('u1')
    await expect(verifier(jwks, { replayCache }).verify(token, { proof: p, method: 'GET', url: URL_ })).rejects.toThrow(/replayed/)
  })

  it('leaves an unbound Bearer token working as before', async () => {
    const { key, jwks } = await keyAndJwks()
    expect((await verifier(jwks).verify(await sign(key, access()))).subject).toBe('u1')
  })
})
