// OIDC discovery — resolve the identity app's endpoints from its issuer so no
// frontend hardcodes them.

export interface OidcProvider {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  userinfo_endpoint?: string
  end_session_endpoint?: string
  introspection_endpoint?: string
  revocation_endpoint?: string
}

export async function discover(issuer: string, fetchFn: typeof fetch = fetch): Promise<OidcProvider> {
  if (!issuer || issuer.trim() === '') throw new Error('maintainerd: issuer is required')
  const url = issuer.replace(/\/+$/, '') + '/.well-known/openid-configuration'
  const res = await fetchFn(url, { headers: { Accept: 'application/json' } })
  if (!res.ok) throw new Error(`maintainerd: OIDC discovery failed (${res.status}) for ${url}`)
  return (await res.json()) as OidcProvider
}
