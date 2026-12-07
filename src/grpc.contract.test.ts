// The ./grpc entry against the live auth's gRPC listener (ECO-041), as core calls
// it: mutual TLS and a private_key_jwt control token minted with no audience.
// Skipped unless MAINTAINERD_CONTRACT_GRPC_ADDR is set; contract/up.sh starts auth
// with the control plane on and writes:
//
//   MAINTAINERD_CONTRACT_GRPC_ADDR, _GRPC_CA_FILE, _GRPC_CERT_FILE, _GRPC_KEY_FILE
//   MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID, _CONTROL_KEY_FILE, _CONTROL_KEY_ID
//     (the control client of service "core", whose policy allows tenant:read only)
//   MAINTAINERD_CONTRACT_TENANT_ID, _TENANT_NAME (the system tenant)
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { privateKeyJwt } from './credentials.js'
import { discover } from './discovery.js'
import { authGrpc, authGrpcTransport, Code } from './grpc.js'
import type { AuthGrpcTransportOptions } from './grpc.js'
import { env, issuer, need } from '../contract/live.js'

const addr = env.MAINTAINERD_CONTRACT_GRPC_ADDR

it.runIf(env.MAINTAINERD_CONTRACT_REQUIRED)('contract: the gRPC suite ran', () => {
  expect(addr, 'MAINTAINERD_CONTRACT_REQUIRED is set but MAINTAINERD_CONTRACT_GRPC_ADDR is not').toBeTruthy()
})

describe.skipIf(!addr || !issuer)('contract: live maintainerd-auth gRPC (PDP and control plane)', () => {
  const file = (k: string) => readFileSync(need(k))
  const options = async (): Promise<AuthGrpcTransportOptions> => ({
    address: addr!,
    credentials: privateKeyJwt({
      tokenEndpoint: (await discover(issuer!)).token_endpoint,
      clientId: need('MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID'),
      privateKeyPkcs8Pem: file('MAINTAINERD_CONTRACT_CONTROL_KEY_FILE').toString(),
      keyId: need('MAINTAINERD_CONTRACT_CONTROL_KEY_ID'),
    }),
    tls: {
      ca: file('MAINTAINERD_CONTRACT_GRPC_CA_FILE'),
      cert: file('MAINTAINERD_CONTRACT_GRPC_CERT_FILE'),
      key: file('MAINTAINERD_CONTRACT_GRPC_KEY_FILE'),
    },
  })
  const tenantMRN = () => `mrn:auth:${need('MAINTAINERD_CONTRACT_TENANT_NAME')}::tenant/${need('MAINTAINERD_CONTRACT_TENANT_ID')}`

  it('the PDP allows the policy action and denies anything else', async () => {
    const auth = authGrpc(authGrpcTransport(await options()))
    const allow = await auth.authorize('tenant:read', tenantMRN())
    expect(allow.error).toBeUndefined()
    expect(allow.allowed).toBe(true)
    expect(allow.policyVersion).toBeTruthy()

    const deny = await auth.authorize('tenant:delete', tenantMRN())
    expect(deny.error).toBeUndefined()
    expect(deny.allowed).toBe(false)
  })

  it('the policy bundle round-trips its ETag', async () => {
    const auth = authGrpc(authGrpcTransport(await options()))
    const src = auth.policyBundle()
    await src.refresh()
    const first = src.current()
    expect(first.bundle.service).toBe('core')
    expect(first.bundle.policies.length).toBeGreaterThan(0)
    expect(first.etag).toBeTruthy()

    const again = await auth.control.services.getMyPolicyBundle({ ifNoneMatch: first.etag })
    expect(again.notModified).toBe(true)
    await src.refresh()
    expect(src.current()).toEqual(first)
  })

  it('a control-plane RPC reads the tenant', async () => {
    const auth = authGrpc(authGrpcTransport(await options()))
    const { tenant } = await auth.control.tenants.getTenant({ tenantId: need('MAINTAINERD_CONTRACT_TENANT_ID') })
    expect(tenant?.name).toBe(need('MAINTAINERD_CONTRACT_TENANT_NAME'))
  })

  it('a call without the control token is refused', async () => {
    const auth = authGrpc(authGrpcTransport({ ...(await options()), credentials: undefined }))
    await expect(auth.control.tenants.getTenant({ tenantId: need('MAINTAINERD_CONTRACT_TENANT_ID') })).rejects.toMatchObject({
      code: Code.Unauthenticated,
    })
  })

  it('an unreachable PDP is a deny', async () => {
    const auth = authGrpc(authGrpcTransport({ ...(await options()), address: '127.0.0.1:1' }))
    const d = await auth.authorize('tenant:read', tenantMRN())
    expect(d.allowed).toBe(false)
    expect(d.unavailable).toBe(true)
  })
})
