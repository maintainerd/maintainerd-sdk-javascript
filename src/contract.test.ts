// Contract test against a real maintainerd-auth (ECO-027, TST-021 case 7). Skipped
// unless MAINTAINERD_CONTRACT_ISSUER is set; contract/up.sh starts and seeds an auth
// and writes the variables (see README "Contract test"). The same variables drive
// the Go SDK's contract_test.go. Node: set NODE_EXTRA_CA_CERTS for a local CA.
import { afterEach, describe, it, expect, vi } from 'vitest'
import { discover } from './discovery.js'
import { clientCredentials, privateKeyJwt } from './credentials.js'
import { TokenVerifier } from './verify.js'
import { introspect, revoke } from './introspect.js'
import { OAuthClient } from './oauth.js'
import { memoryTokenStore } from './storage.js'
import { env, hostedLogin, issuer, need, pkjwtKey, stubBrowser } from '../contract/live.js'

describe.skipIf(!issuer)('contract: live maintainerd-auth', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('discovers, mints, verifies, introspects and revokes', async () => {
    const clientId = need('MAINTAINERD_CONTRACT_CLIENT_ID')
    const clientSecret = need('MAINTAINERD_CONTRACT_CLIENT_SECRET')
    const audience = need('MAINTAINERD_CONTRACT_AUDIENCE')
    const tenant = need('MAINTAINERD_CONTRACT_TENANT_ID')

    const p = await discover(issuer!)
    expect(p.introspection_endpoint).toBeTruthy()
    expect(p.revocation_endpoint).toBeTruthy()

    const token = await clientCredentials({ tokenEndpoint: p.token_endpoint, clientId, clientSecret, audience }).token()
    expect(token).toBeTruthy()

    const v = new TokenVerifier({ jwksUri: p.jwks_uri, issuer: issuer!, audience, expectedTenant: tenant })
    const got = await v.verify(token!)
    expect(got.tenant).toBe(tenant)
    expect(got.claims.client_id).toBe(clientId)

    await expect(new TokenVerifier({ jwksUri: p.jwks_uri, issuer: issuer!, audience: audience + '-other' }).verify(token!)).rejects.toThrow()
    await expect(
      new TokenVerifier({ jwksUri: p.jwks_uri, issuer: issuer!, audience, expectedTenant: '00000000-0000-0000-0000-000000000000' }).verify(token!),
    ).rejects.toThrow()
    await expect(new TokenVerifier({ jwksUri: p.jwks_uri, issuer: issuer + '/other', audience }).verify(token!)).rejects.toThrow()

    const ic = { introspectionEndpoint: p.introspection_endpoint!, clientId, clientSecret }
    const active = await introspect(token!, ic)
    expect(active.active).toBe(true)
    expect(active.tenant_id).toBe(tenant)

    await revoke(token!, 'access_token', { revocationEndpoint: p.revocation_endpoint!, clientId, clientSecret })
    expect((await introspect(token!, ic)).active).toBe(false)
  })

  it('mints with private_key_jwt', async () => {
    const audience = need('MAINTAINERD_CONTRACT_AUDIENCE')
    const clientId = need('MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID')
    const p = await discover(issuer!)
    const token = await privateKeyJwt({
      tokenEndpoint: p.token_endpoint,
      clientId,
      privateKeyPkcs8Pem: pkjwtKey(),
      keyId: need('MAINTAINERD_CONTRACT_PKJWT_KEY_ID'),
      audience,
    }).token()
    const got = await new TokenVerifier({ jwksUri: p.jwks_uri, issuer: issuer!, audience }).verify(token!)
    expect(got.claims.client_id).toBe(clientId)
    expect(got.tenant).toBe(need('MAINTAINERD_CONTRACT_TENANT_ID'))
  })

  it('signs a user in with code + PKCE, refreshes, reads userinfo and logs out', async () => {
    const clientId = need('MAINTAINERD_CONTRACT_SPA_CLIENT_ID')
    const redirectUri = need('MAINTAINERD_CONTRACT_SPA_REDIRECT_URI')
    const audience = need('MAINTAINERD_CONTRACT_AUDIENCE')
    const { location, nav } = stubBrowser(new URL(redirectUri).origin)
    const store = memoryTokenStore()
    const auth = new OAuthClient({ issuer: issuer!, clientId, redirectUri, audience, store })
    const p = await discover(issuer!)

    await auth.login('/after-login')
    expect(nav.assigned.startsWith(p.authorization_endpoint + '?')).toBe(true)
    const back = await hostedLogin(nav.assigned, clientId)
    location.href = back
    expect(await auth.handleCallback()).toEqual({ returnTo: '/after-login' })

    // The access token is for the API, the user's, and of this tenant; the ID token
    // verified inside handleCallback (signature, iss, aud, nonce) and is no access token.
    const first = store.get()!
    expect(first.refresh_token).toBeTruthy()
    const v = new TokenVerifier({ jwksUri: p.jwks_uri, issuer: p.issuer, audience, expectedTenant: need('MAINTAINERD_CONTRACT_TENANT_ID') })
    const user = await v.verify((await auth.getAccessToken())!)
    expect(user.claims.client_id).toBe(clientId)
    await expect(new TokenVerifier({ jwksUri: p.jwks_uri, issuer: p.issuer, audience: clientId }).verify(first.id_token!)).rejects.toThrow(
      /not an access token/,
    )

    // Expire it locally: getAccessToken refreshes, and auth rotates the refresh token.
    store.set({ ...first, expires_at: Date.now() })
    const refreshed = await auth.getAccessToken()
    expect(refreshed).toBeTruthy()
    expect(refreshed).not.toBe(first.access_token)
    expect(store.get()!.refresh_token).not.toBe(first.refresh_token)
    expect((await v.verify(refreshed!)).subject).toBe(user.subject)

    const info = await auth.userInfo()
    expect(info?.sub).toBe(user.subject)

    const idToken = store.get()!.id_token!
    await auth.logout()
    expect(auth.isAuthenticated()).toBe(false)
    const end = new URL(nav.assigned)
    expect(`${end.origin}${end.pathname}`).toBe(p.end_session_endpoint)
    expect(end.searchParams.get('client_id')).toBe(clientId)
    expect(end.searchParams.get('id_token_hint')).toBe(idToken)
  })
})

// Guard against a CI job that silently skips: the workflow sets this.
it.runIf(env.MAINTAINERD_CONTRACT_REQUIRED)('contract: the live suites ran', () => {
  expect(issuer, 'MAINTAINERD_CONTRACT_REQUIRED is set but MAINTAINERD_CONTRACT_ISSUER is not').toBeTruthy()
})
