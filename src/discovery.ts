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
  let doc: OidcProvider
  try {
    doc = JSON.parse(await res.text()) as OidcProvider
  } catch {
    throw new Error(
      `maintainerd: ${url} did not return JSON. This looks like the hosted login app, not the issuer: ` +
        'use the auth API host (APP_PUBLIC_HOSTNAME) as the issuer.',
    )
  }
  // OIDC Discovery §4.3: the document's issuer MUST equal the URL it was fetched from.
  const want = issuer.replace(/\/+$/, '')
  const got = String(doc.issuer ?? '').replace(/\/+$/, '')
  if (got !== want) throw new Error(`maintainerd: issuer mismatch: configured ${want}, discovery says ${got}`)
  return doc
}
