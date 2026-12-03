// Contract test against a real maintainerd-auth (ECO-027). Skipped unless
// MAINTAINERD_CONTRACT_ISSUER is set; the same variables as the Go SDK's
// contract_test.go (see README "Contract test"). Node: set NODE_EXTRA_CA_CERTS
// for a local CA.
import { describe, it, expect } from 'vitest'
import { discover } from './discovery.js'
import { clientCredentials } from './credentials.js'
import { TokenVerifier } from './verify.js'
import { introspect, revoke } from './introspect.js'

const env = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env ?? {}
const issuer = env.MAINTAINERD_CONTRACT_ISSUER

describe.skipIf(!issuer)('contract: live maintainerd-auth', () => {
  const need = (k: string): string => {
    const v = env[k]
    if (!v) throw new Error(`${k} is required with MAINTAINERD_CONTRACT_ISSUER`)
    return v
  }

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

    const ic = { introspectionEndpoint: p.introspection_endpoint!, clientId, clientSecret }
    const active = await introspect(token!, ic)
    expect(active.active).toBe(true)
    expect(active.tenant_id).toBe(tenant)

    await revoke(token!, 'access_token', { revocationEndpoint: p.revocation_endpoint!, clientId, clientSecret })
    expect((await introspect(token!, ic)).active).toBe(false)
  })
})
