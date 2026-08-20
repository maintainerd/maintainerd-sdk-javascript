// Token introspection (RFC 7662) and revocation (RFC 7009) — for a third-party
// app or backend that wants auth to be the source of truth for a token's state
// (an alternative to local JWKS verification), or to revoke a token on logout.
// Isomorphic (fetch only).

export interface IntrospectionConfig {
  /** Auth's introspection endpoint (discovery: introspection_endpoint). */
  introspectionEndpoint: string
  clientId: string
  /** Client secret for confidential clients (omit for public clients). */
  clientSecret?: string
  fetch?: typeof fetch
}

export interface IntrospectionResult {
  active: boolean
  scope?: string
  client_id?: string
  sub?: string
  aud?: string | string[]
  iss?: string
  exp?: number
  iat?: number
  token_type?: string
  [key: string]: unknown
}

/** Ask auth whether a token is active and what it authorizes (RFC 7662). */
export async function introspect(token: string, cfg: IntrospectionConfig): Promise<IntrospectionResult> {
  const form = new URLSearchParams({ token, client_id: cfg.clientId })
  if (cfg.clientSecret) form.set('client_secret', cfg.clientSecret)
  const res = await (cfg.fetch ?? fetch)(cfg.introspectionEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: form.toString(),
  })
  if (!res.ok) throw new Error(`maintainerd: introspection failed (${res.status})`)
  return (await res.json()) as IntrospectionResult
}

export interface RevocationConfig {
  /** Auth's revocation endpoint (discovery: revocation_endpoint). */
  revocationEndpoint: string
  clientId: string
  clientSecret?: string
  fetch?: typeof fetch
}

/** Revoke an access or refresh token (RFC 7009). Idempotent per the spec. */
export async function revoke(
  token: string,
  tokenTypeHint: 'access_token' | 'refresh_token' | undefined,
  cfg: RevocationConfig,
): Promise<void> {
  const form = new URLSearchParams({ token, client_id: cfg.clientId })
  if (tokenTypeHint) form.set('token_type_hint', tokenTypeHint)
  if (cfg.clientSecret) form.set('client_secret', cfg.clientSecret)
  const res = await (cfg.fetch ?? fetch)(cfg.revocationEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: form.toString(),
  })
  // RFC 7009: the endpoint returns 200 even for an unknown token.
  if (!res.ok) throw new Error(`maintainerd: revocation failed (${res.status})`)
}
