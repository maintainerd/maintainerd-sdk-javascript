// Credentials — how a caller (a Node backend service, or any client) obtains an
// access token to call maintainerd services. Isomorphic: token acquisition uses
// fetch + Web Crypto, which exist in browsers and Node >= 18.

import { requestToken } from './http.js'
import { base64Decode, base64UrlEncode, base64UrlEncodeString } from './base64url.js'

/** Supplies the bearer token to attach to a request, or null for anonymous. */
export interface Credentials {
  token(): Promise<string | null>
}

/** A fixed token (e.g. injected via a secret manager). */
export function staticToken(token: string): Credentials {
  return { token: async () => token }
}

/** No credentials — for endpoints that don't require auth. */
export const anonymous: Credentials = { token: async () => null }

/** Caches a fetched token until shortly before it expires. */
function cachedSource(fetchFresh: () => Promise<{ token: string; ttlMs: number }>): Credentials {
  let state: { token: string; exp: number } | null = null
  return {
    async token() {
      if (state && Date.now() < state.exp) return state.token
      const { token, ttlMs } = await fetchFresh()
      const skew = Math.min(30_000, ttlMs / 2)
      state = { token, exp: Date.now() + ttlMs - skew }
      return token
    },
  }
}

export interface ClientCredentialsConfig {
  tokenEndpoint: string
  clientId: string
  clientSecret: string
  audience?: string
  scopes?: string[]
  fetch?: typeof fetch
}

/** OAuth2 client_credentials grant — a service with a shared secret. */
export function clientCredentials(cfg: ClientCredentialsConfig): Credentials {
  const f = cfg.fetch ?? fetch
  return cachedSource(async () => {
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
    })
    if (cfg.audience) form.set('audience', cfg.audience)
    if (cfg.scopes?.length) form.set('scope', cfg.scopes.join(' '))
    const data = await requestToken(cfg.tokenEndpoint, form, f)
    return { token: data.access_token, ttlMs: (data.expires_in ?? 300) * 1000 }
  })
}

export interface PrivateKeyJwtConfig {
  tokenEndpoint: string
  clientId: string
  /** The client's RSA private key in PKCS#8 PEM (Web Crypto imports PKCS#8). */
  privateKeyPkcs8Pem: string
  /** kid of the public JWK registered with auth. */
  keyId?: string
  audience?: string
  scopes?: string[]
  fetch?: typeof fetch
}

/**
 * RFC 7523 private_key_jwt grant — the client keeps the private key; auth holds
 * only the public JWKS. The Node-side counterpart of the Go SDK's PrivateKeyJWT.
 */
export function privateKeyJwt(cfg: PrivateKeyJwtConfig): Credentials {
  const f = cfg.fetch ?? fetch
  return cachedSource(async () => {
    const assertion = await signClientAssertion(cfg.privateKeyPkcs8Pem, cfg.clientId, cfg.tokenEndpoint, cfg.keyId)
    const form = new URLSearchParams({
      grant_type: 'client_credentials',
      // RFC 7523 makes client_id optional, but auth looks the client up by it before
      // reading the assertion and refuses the request without it.
      client_id: cfg.clientId,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion,
    })
    if (cfg.audience) form.set('audience', cfg.audience)
    if (cfg.scopes?.length) form.set('scope', cfg.scopes.join(' '))
    const data = await requestToken(cfg.tokenEndpoint, form, f)
    return { token: data.access_token, ttlMs: (data.expires_in ?? 300) * 1000 }
  })
}

async function signClientAssertion(pkcs8Pem: string, clientId: string, tokenEndpoint: string, kid?: string): Promise<string> {
  const key = await importRsaPrivateKey(pkcs8Pem)
  const now = Math.floor(Date.now() / 1000)
  const header: Record<string, unknown> = { alg: 'RS256', typ: 'JWT' }
  if (kid) header.kid = kid
  const jti = new Uint8Array(16)
  crypto.getRandomValues(jti)
  const payload = {
    iss: clientId,
    sub: clientId,
    aud: tokenEndpoint,
    jti: base64UrlEncode(jti),
    iat: now,
    exp: now + 300,
  }
  const signingInput = `${base64UrlEncodeString(JSON.stringify(header))}.${base64UrlEncodeString(JSON.stringify(payload))}`
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, new TextEncoder().encode(signingInput))
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`
}

async function importRsaPrivateKey(pkcs8Pem: string): Promise<CryptoKey> {
  const body = pkcs8Pem
    .replace(/-----BEGIN [^-]+-----/, '')
    .replace(/-----END [^-]+-----/, '')
    .replace(/\s+/g, '')
  const der = base64Decode(body)
  return crypto.subtle.importKey('pkcs8', der as BufferSource, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
}
