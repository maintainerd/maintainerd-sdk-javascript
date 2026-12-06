// Shared by the live contract suites (src/contract.test.ts, src/docs.contract.test.ts):
// the MAINTAINERD_CONTRACT_* variables contract/seed.mjs writes, a stand-in for the
// browser globals OAuthClient uses, and the hosted login played over HTTP the way
// auth's own e2e tier plays it (tests/e2e/rp_oidc_test.go authorizeInBrowser).
import { readFileSync } from 'node:fs'
import { vi } from 'vitest'

export const env = process.env
export const issuer = env.MAINTAINERD_CONTRACT_ISSUER

/** A seeded value; the suites only run when the issuer is set, so a gap is a broken seed. */
export function need(k: string): string {
  const v = env[k]
  if (!v) throw new Error(`${k} is required with MAINTAINERD_CONTRACT_ISSUER (run contract/up.sh)`)
  return v
}

export const pkjwtKey = (): string => readFileSync(need('MAINTAINERD_CONTRACT_PKJWT_KEY_FILE'), 'utf8')

/** window.location and sessionStorage for OAuthClient; `assigned` is where it navigated. */
export function stubBrowser(origin: string) {
  const store = new Map<string, string>()
  const nav = { assigned: '', replaced: '' }
  const location = {
    origin,
    pathname: '/',
    search: '',
    href: `${origin}/`,
    assign: (u: string) => void (nav.assigned = u),
    replace: (u: string) => void (nav.replaced = u),
  }
  vi.stubGlobal('window', { location })
  vi.stubGlobal('location', location)
  vi.stubGlobal('sessionStorage', {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  })
  return { location, nav }
}

/**
 * The user signs in on the hosted login (cookie session) and the identity app
 * forwards the authorization request to GET /api/v1/oauth/authorize. Returns the
 * redirect back to the app (`…/callback?code=…&state=…`).
 */
export async function hostedLogin(authorizeUrl: string, clientId: string): Promise<string> {
  const login = await fetch(`${issuer}/api/v1/login?client_id=${encodeURIComponent(clientId)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Token-Delivery': 'cookie' },
    body: JSON.stringify({ username: need('MAINTAINERD_CONTRACT_USERNAME'), password: need('MAINTAINERD_CONTRACT_PASSWORD') }),
  })
  if (!login.ok) throw new Error(`hosted login: ${login.status} ${await login.text()}`)
  const cookie = login.headers
    .getSetCookie()
    .map((c) => c.split(';')[0])
    .join('; ')
  const res = await fetch(`${issuer}/api/v1/oauth/authorize?${new URL(authorizeUrl).searchParams}`, { headers: { cookie } })
  const body = (await res.json()) as { data?: { redirect_uri?: string } }
  if (!res.ok || !body.data?.redirect_uri) throw new Error(`authorize: ${res.status} ${JSON.stringify(body)}`)
  return body.data.redirect_uri
}

const b64u = (b: ArrayBuffer | Uint8Array | string) => Buffer.from(typeof b === 'string' ? b : new Uint8Array(b)).toString('base64url')

/** An RFC 9449 client: an ES256 key and proofs signed with it. */
export async function dpopKey() {
  const { privateKey, publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
  return async (htm: string, htu: string, extra: Record<string, string> = {}): Promise<string> => {
    const head = b64u(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } }))
    const body = b64u(JSON.stringify({ jti: crypto.randomUUID(), htm, htu, iat: Math.floor(Date.now() / 1000), ...extra }))
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, new TextEncoder().encode(`${head}.${body}`))
    return `${head}.${body}.${b64u(sig)}`
  }
}

export const ath = async (token: string) => b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token)))

/** client_credentials with a DPoP proof, answering one DPoP-Nonce challenge (RFC 9449 §8). */
export async function mintDPoP(tokenEndpoint: string, proof: Awaited<ReturnType<typeof dpopKey>>): Promise<string> {
  const form = new URLSearchParams({
    grant_type: 'client_credentials',
    client_id: need('MAINTAINERD_CONTRACT_CLIENT_ID'),
    client_secret: need('MAINTAINERD_CONTRACT_CLIENT_SECRET'),
    audience: need('MAINTAINERD_CONTRACT_AUDIENCE'),
  })
  const post = async (nonce?: string) =>
    fetch(tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', DPoP: await proof('POST', tokenEndpoint, nonce ? { nonce } : {}) },
      body: form,
    })
  let res = await post()
  const nonce = res.headers.get('dpop-nonce')
  if (!res.ok && nonce) res = await post(nonce)
  const body = (await res.json()) as { access_token?: string; token_type?: string }
  if (!res.ok || body.token_type !== 'DPoP' || !body.access_token) throw new Error(`DPoP mint: ${res.status} ${JSON.stringify(body)}`)
  return body.access_token
}
