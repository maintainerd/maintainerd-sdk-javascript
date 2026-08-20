// Token verification — validate a maintainerd (system-Auth) JWT against the
// public JWKS. Isomorphic (Web Crypto). The JS twin of the Go SDK's
// auth.Verifier: a Node backend that is a resource server verifies incoming
// tokens with this.

import { base64UrlDecode, base64UrlDecodeToString } from './base64url.js'

export interface VerifyConfig {
  /** Auth's JWKS URL (from OIDC discovery: jwks_uri). */
  jwksUri: string
  /** Optional issuer to enforce. */
  issuer?: string
  /** Optional audience to enforce (the API identifier). */
  audience?: string
  /** Allowed clock skew in seconds for exp/nbf (default 60). */
  leewaySeconds?: number
  fetch?: typeof fetch
}

export interface VerifiedToken {
  subject?: string
  tenant?: string
  scopes: string[]
  claims: Record<string, unknown>
}

export class TokenVerifier {
  private keys = new Map<string, CryptoKey>()
  private jwks: JsonWebKey[] | null = null

  constructor(private cfg: VerifyConfig) {}

  /** Verify a bearer token: signature (RS256 via JWKS), exp/nbf, issuer, audience. */
  async verify(token: string): Promise<VerifiedToken> {
    const parts = token.split('.')
    if (parts.length !== 3) throw new Error('maintainerd: malformed JWT')
    const [headerB64, payloadB64, sigB64] = parts as [string, string, string]

    const header = JSON.parse(base64UrlDecodeToString(headerB64)) as { alg?: string; kid?: string }
    if (header.alg !== 'RS256') throw new Error(`maintainerd: unsupported JWT alg ${header.alg}`)

    const key = await this.keyFor(header.kid)
    const ok = await crypto.subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5' },
      key,
      base64UrlDecode(sigB64) as BufferSource,
      new TextEncoder().encode(`${headerB64}.${payloadB64}`),
    )
    if (!ok) throw new Error('maintainerd: invalid token signature')

    const claims = JSON.parse(base64UrlDecodeToString(payloadB64)) as Record<string, unknown>
    const now = Math.floor(Date.now() / 1000)
    const leeway = this.cfg.leewaySeconds ?? 60
    if (typeof claims.exp === 'number' && now >= claims.exp + leeway) throw new Error('maintainerd: token expired')
    if (typeof claims.nbf === 'number' && now + leeway < claims.nbf) throw new Error('maintainerd: token not yet valid')
    if (this.cfg.issuer && claims.iss !== this.cfg.issuer) throw new Error('maintainerd: issuer mismatch')
    if (this.cfg.audience && !audienceMatches(claims.aud, this.cfg.audience)) throw new Error('maintainerd: audience mismatch')

    return {
      subject: typeof claims.sub === 'string' ? claims.sub : undefined,
      tenant: typeof claims.tenant === 'string' ? claims.tenant : undefined,
      scopes: typeof claims.scope === 'string' ? claims.scope.split(' ').filter(Boolean) : [],
      claims,
    }
  }

  private async keyFor(kid?: string): Promise<CryptoKey> {
    if (kid && this.keys.has(kid)) return this.keys.get(kid) as CryptoKey
    await this.loadJwks() // refresh on a kid miss (key rotation)
    const jwk = (this.jwks ?? []).find(
      (k) => (kid ? (k as { kid?: string }).kid === kid : true) && k.kty === 'RSA',
    )
    if (!jwk) throw new Error('maintainerd: no matching JWK for token')
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
    const jwkKid = (jwk as { kid?: string }).kid
    if (jwkKid) this.keys.set(jwkKid, key)
    return key
  }

  private async loadJwks(): Promise<void> {
    const res = await (this.cfg.fetch ?? fetch)(this.cfg.jwksUri, { headers: { Accept: 'application/json' } })
    if (!res.ok) throw new Error(`maintainerd: JWKS fetch failed (${res.status})`)
    const body = (await res.json()) as { keys?: JsonWebKey[] }
    this.jwks = body.keys ?? []
    this.keys.clear()
  }
}

function audienceMatches(aud: unknown, expected: string): boolean {
  if (typeof aud === 'string') return aud === expected
  if (Array.isArray(aud)) return aud.includes(expected)
  return false
}
