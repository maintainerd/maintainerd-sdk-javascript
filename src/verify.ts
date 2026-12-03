// Token verification — validate a maintainerd (system-Auth) JWT against the
// public JWKS. Isomorphic (Web Crypto). The JS twin of the Go SDK's
// auth.Verifier: a Node backend that is a resource server verifies incoming
// tokens with this.

import { base64UrlDecode, base64UrlDecodeToString, base64UrlEncode } from './base64url.js'

export interface VerifyConfig {
  /** Auth's JWKS URL (from OIDC discovery: jwks_uri). */
  jwksUri: string
  /** Required. Auth's issuer: its APP_PUBLIC_HOSTNAME (the API host), i.e. discovery's `issuer`. */
  issuer: string
  /** Required. This API's identifier (the token `aud`). Auth signs every tenant's and
   *  client's tokens with one key, so without it any token auth ever issued passes. */
  audience: string
  /** Optional. Accept only access tokens of this tenant (the `tenant_id` claim, a UUID):
   *  auth signs every tenant's tokens with one key and issuer. Unset accepts any tenant. */
  expectedTenant?: string
  /** Allowed clock skew in seconds for exp/nbf (default 60). */
  leewaySeconds?: number
  /** Shared DPoP proof replay guard for replicas (e.g. Redis SET NX with an expiry).
   *  Defaults to a per-process map. */
  replayCache?: ReplayCache
  fetch?: typeof fetch
}

/** Records a DPoP proof id until `expiresAt` (epoch seconds), atomically, and
 *  returns true only if it was not already recorded. A rejection refuses the proof. */
export interface ReplayCache {
  store(id: string, expiresAt: number): boolean | Promise<boolean>
}

export interface VerifiedToken {
  subject?: string
  /** Auth's `tenant_id` claim (the tenant UUID). */
  tenant?: string
  /** The space-separated `scope` claim. */
  scopes: string[]
  /** The `permissions` array auth mints from the caller's roles for an API audience. */
  permissions: string[]
  claims: Record<string, unknown>
}

/** What a DPoP proof is checked against (RFC 9449 §4.3). Pass it when the request
 *  used `Authorization: DPoP <token>`; `proof` is the request's `DPoP` header. */
export interface DPoPRequest {
  proof: string | null | undefined
  method: string
  /** The full request URL as the client addressed it (scheme, host, path). */
  url: string
}

type Alg = 'RS256' | 'PS256' | 'ES256'
const ALGS: Record<Alg, { importParams: RsaHashedImportParams | EcKeyImportParams; verifyParams: AlgorithmIdentifier | RsaPssParams | EcdsaParams }> = {
  RS256: { importParams: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, verifyParams: { name: 'RSASSA-PKCS1-v1_5' } },
  PS256: { importParams: { name: 'RSA-PSS', hash: 'SHA-256' }, verifyParams: { name: 'RSA-PSS', saltLength: 32 } },
  ES256: { importParams: { name: 'ECDSA', namedCurve: 'P-256' }, verifyParams: { name: 'ECDSA', hash: 'SHA-256' } },
}
// Auth signs with an RSA key store: RS256, or PS256 when a tenant selects it (TOK-011).
const TOKEN_ALGS: Alg[] = ['RS256', 'PS256']
// Freshness window for DPoP proofs, matching auth's own validator.
const PROOF_MAX_AGE = 300
const PROOF_FUTURE_SKEW = 30
// Minimum gap between JWKS fetches, so tokens with random kids cannot make every
// request refetch auth's JWKS (ECO-029). Matches the Go SDK.
const JWKS_MIN_REFETCH_MS = 10_000

export class TokenVerifier {
  private keys = new Map<string, CryptoKey>()
  private jwks: JsonWebKey[] | null = null
  private jwksLoading: Promise<void> | null = null
  private jwksAttemptedAt = -Infinity
  private seenProofs = new Map<string, number>() // `${jkt}:${jti}` → expiry (s); replay guard

  constructor(private cfg: VerifyConfig) {
    if (!cfg?.jwksUri || !cfg.issuer || !cfg.audience) {
      throw new Error('maintainerd: TokenVerifier requires jwksUri, issuer and audience')
    }
  }

  /** Verify an access token: signature (RS256/PS256 via JWKS), exp/nbf, issuer,
   *  audience and token type. A DPoP-bound token (`cnf.jkt`) needs `dpop`. */
  async verify(token: string, dpop?: DPoPRequest): Promise<VerifiedToken> {
    const v = await this.verifyJwt(token, true)
    // Defence in depth on top of typ: the same rule as auth's IsAccessTokenType.
    const type = v.claims.token_type
    if (type !== 'access_token' && type !== 'DPoP') throw new Error('maintainerd: token is not an access token')
    if (this.cfg.expectedTenant && v.claims.tenant_id !== this.cfg.expectedTenant) throw new Error('maintainerd: tenant mismatch')
    const jkt = (v.claims.cnf as { jkt?: unknown } | undefined)?.jkt
    if (dpop || jkt !== undefined) await this.checkDPoP(token, jkt, dpop)
    return v
  }

  /** Verify an OIDC ID token (signature, exp/nbf, issuer, audience = client id). */
  async verifyIdToken(token: string): Promise<VerifiedToken> {
    const v = await this.verifyJwt(token)
    if (v.claims.token_type !== 'id_token') throw new Error('maintainerd: token is not an ID token')
    return v
  }

  private async verifyJwt(token: string, accessToken = false): Promise<VerifiedToken> {
    const parts = token.split('.')
    if (parts.length !== 3) throw new Error('maintainerd: malformed JWT')
    const [headerB64, payloadB64, sigB64] = parts as [string, string, string]

    const header = JSON.parse(base64UrlDecodeToString(headerB64)) as { alg?: string; kid?: string; typ?: string }
    // RFC 9068 §4: auth types access tokens at+jwt; ID, refresh and logout tokens are JWT.
    const typ = header.typ?.toLowerCase()
    if (accessToken && typ !== 'at+jwt' && typ !== 'application/at+jwt') throw new Error('maintainerd: token is not an access token')
    if (!TOKEN_ALGS.includes(header.alg as Alg)) throw new Error(`maintainerd: unsupported JWT alg ${header.alg}`)
    const alg = header.alg as Alg

    const key = await this.keyFor(header.kid, alg)
    const ok = await crypto.subtle.verify(
      ALGS[alg].verifyParams,
      key,
      base64UrlDecode(sigB64) as BufferSource,
      new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    )
    if (!ok) throw new Error('maintainerd: invalid token signature')

    const claims = JSON.parse(base64UrlDecodeToString(payloadB64)) as Record<string, unknown>
    const now = Math.floor(Date.now() / 1000)
    const leeway = this.cfg.leewaySeconds ?? 60
    if (typeof claims.exp !== 'number') throw new Error('maintainerd: token has no exp')
    if (now >= claims.exp + leeway) throw new Error('maintainerd: token expired')
    if (typeof claims.nbf === 'number' && now + leeway < claims.nbf) throw new Error('maintainerd: token not yet valid')
    if (claims.iss !== this.cfg.issuer) throw new Error('maintainerd: issuer mismatch')
    if (!audienceMatches(claims.aud, this.cfg.audience)) throw new Error('maintainerd: audience mismatch')

    const tenant = claims.tenant_id ?? claims.tenant
    return {
      subject: typeof claims.sub === 'string' ? claims.sub : undefined,
      tenant: typeof tenant === 'string' ? tenant : undefined,
      scopes: typeof claims.scope === 'string' ? claims.scope.split(' ').filter(Boolean) : [],
      permissions: Array.isArray(claims.permissions) ? claims.permissions.filter((p): p is string => typeof p === 'string') : [],
      claims,
    }
  }

  private async checkDPoP(token: string, jkt: unknown, d: DPoPRequest | undefined): Promise<void> {
    const fail = (why: string) => new Error(`maintainerd: DPoP-bound token requires a valid DPoP proof (${why})`)
    if (typeof jkt !== 'string' || !jkt) throw fail('token is not DPoP-bound')
    const parts = d?.proof?.split('.')
    if (!d || !parts || parts.length !== 3) throw fail('no proof')
    const [h, p, s] = parts as [string, string, string]
    const header = JSON.parse(base64UrlDecodeToString(h)) as { typ?: string; alg?: string; jwk?: Record<string, string> }
    const jwk = header.jwk
    if (header.typ !== 'dpop+jwt' || !(header.alg as Alg) || !ALGS[header.alg as Alg] || !jwk || 'd' in jwk) throw fail('bad proof header')
    const alg = header.alg as Alg
    const key = await crypto.subtle.importKey('jwk', bareJwk(jwk), ALGS[alg].importParams, false, ['verify'])
    const sigOk = await crypto.subtle.verify(ALGS[alg].verifyParams, key, base64UrlDecode(s) as BufferSource, new TextEncoder().encode(`${h}.${p}`))
    if (!sigOk) throw fail('bad proof signature')
    if ((await thumbprint(jwk)) !== jkt) throw fail('proof key does not match cnf.jkt')

    const c = JSON.parse(base64UrlDecodeToString(p)) as { jti?: unknown; htm?: unknown; htu?: unknown; iat?: unknown; ath?: unknown }
    const now = Math.floor(Date.now() / 1000)
    if (typeof c.jti !== 'string' || !c.jti || typeof c.iat !== 'number') throw fail('proof lacks jti or iat')
    if (typeof c.htm !== 'string' || c.htm.toUpperCase() !== d.method.toUpperCase() || !htuMatches(c.htu, d.url)) {
      throw fail('proof htm/htu do not match the request')
    }
    if (now - c.iat > PROOF_MAX_AGE || c.iat - now > PROOF_FUTURE_SKEW) throw fail('proof is stale or from the future')
    if (c.ath !== (await sha256b64(token))) throw fail('proof ath does not match the token')

    const id = `${jkt}:${c.jti}`
    const expiresAt = now + PROOF_MAX_AGE + PROOF_FUTURE_SKEW
    if (this.cfg.replayCache) {
      if (!(await this.cfg.replayCache.store(id, expiresAt))) throw fail('proof replayed')
      return
    }
    for (const [k, exp] of this.seenProofs) if (exp < now) this.seenProofs.delete(k)
    if (this.seenProofs.has(id)) throw fail('proof replayed')
    this.seenProofs.set(id, expiresAt)
  }

  private async keyFor(kid: string | undefined, alg: Alg): Promise<CryptoKey> {
    const cacheKey = `${kid}:${alg}`
    if (kid && this.keys.has(cacheKey)) return this.keys.get(cacheKey) as CryptoKey
    await this.refreshJwks() // refresh on a kid miss (key rotation), throttled
    const jwk = (this.jwks ?? []).find(
      (k) => (kid ? (k as { kid?: string }).kid === kid : true) && k.kty === 'RSA',
    )
    if (!jwk) throw new Error('maintainerd: no matching JWK for token')
    const key = await crypto.subtle.importKey('jwk', bareJwk(jwk), ALGS[alg].importParams, false, ['verify'])
    const jwkKid = (jwk as { kid?: string }).kid
    if (jwkKid) this.keys.set(`${jwkKid}:${alg}`, key)
    return key
  }

  /** One fetch at a time, and at most one per JWKS_MIN_REFETCH_MS. */
  private refreshJwks(): Promise<void> {
    if (this.jwksLoading) return this.jwksLoading
    if (Date.now() - this.jwksAttemptedAt < JWKS_MIN_REFETCH_MS) return Promise.resolve()
    this.jwksAttemptedAt = Date.now()
    this.jwksLoading = this.loadJwks().finally(() => {
      this.jwksLoading = null
    })
    return this.jwksLoading
  }

  private async loadJwks(): Promise<void> {
    const res = await (this.cfg.fetch ?? fetch)(this.cfg.jwksUri, { headers: { Accept: 'application/json' } })
    if (!res.ok) throw new Error(`maintainerd: JWKS fetch failed (${res.status})`)
    const body = (await res.json()) as { keys?: JsonWebKey[] }
    this.jwks = body.keys ?? []
    this.keys.clear()
  }
}

/** Key material only. Auth's JWKS carries no `alg` (a tenant may sign RS256 or PS256
 *  with one key, TOK-011), and Web Crypto refuses an import whose `alg` differs. */
function bareJwk(jwk: JsonWebKey | Record<string, string>): JsonWebKey {
  const { kty, n, e, crv, x, y } = jwk as Record<string, string>
  return Object.fromEntries(Object.entries({ kty, n, e, crv, x, y }).filter(([, v]) => v !== undefined)) as JsonWebKey
}

/** RFC 7638 SHA-256 JWK thumbprint (what auth stamps as cnf.jkt). */
async function thumbprint(jwk: Record<string, string>): Promise<string> {
  const { kty, n, e, crv, x, y } = jwk
  return sha256b64(JSON.stringify(kty === 'EC' ? { crv, kty, x, y } : { e, kty, n }))
}

async function sha256b64(s: string): Promise<string> {
  return base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))))
}

/** htu matches the request URL ignoring query and fragment (RFC 9449 §4.3). */
function htuMatches(htu: unknown, requestUrl: string): boolean {
  try {
    const a = new URL(String(htu))
    const b = new URL(requestUrl)
    return a.protocol === b.protocol && a.host === b.host && a.pathname === b.pathname
  } catch {
    return false
  }
}

function audienceMatches(aud: unknown, expected: string): boolean {
  if (typeof aud === 'string') return aud === expected
  if (Array.isArray(aud)) return aud.includes(expected)
  return false
}
