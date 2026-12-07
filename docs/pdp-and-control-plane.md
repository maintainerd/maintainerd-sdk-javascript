# PDP and control plane (Node.js)

The `@maintainerd/maintainerd-sdk-javascript/grpc` entry point is a typed gRPC
client for maintainerd-auth's runtime and control-plane services. It is for
platform services and maintainerd core, not browsers. It covers:

- **The PDP.** `authorize()` asks auth whether a principal may perform an
  action on a resource MRN.
- **The policy bundle.** `policyBundle()` keeps the caller's own policies for
  local evaluation, refreshed with ETags.
- **The control plane.** `control.*` is one typed client per service core
  drives: bootstrap, tenants, services, APIs, permissions, policies, roles,
  clients, workload identity and introspection. The contract is
  [`docs/integration/core.md`](https://github.com/maintainerd/maintainerd-auth/blob/main/docs/integration/core.md)
  in maintainerd-auth.

The message and service types are generated from auth's published proto module
(`src/gen`, `npm run proto`).

## Install

The main and browser entries have no dependencies. This entry needs three
optional peer dependencies and Node.js 20 or later:

```bash
npm i @maintainerd/maintainerd-sdk-javascript @bufbuild/protobuf @connectrpc/connect @connectrpc/connect-node
```

## Connect

Auth's gRPC listener (`:50051`) has two requirements:

- **Mutual TLS.** With the control plane on (`CONTROL_PLANE_ENABLED`), auth
  requires a client certificate. Pass `tls.cert` and `tls.key`, and `tls.ca`
  for a private CA.
- **A token minted with no audience.** gRPC accepts only a token whose `aud`
  is its `client_id`, from a client linked to a service. For core, that is the
  control client `EnsureControlClient` registered. Do not pass `audience` to
  `privateKeyJwt`.

<!-- snippet: pdp/authorize -->
```ts
import { readFileSync } from 'node:fs'
import { discover, privateKeyJwt } from '@maintainerd/maintainerd-sdk-javascript'
import { authGrpc, authGrpcTransport } from '@maintainerd/maintainerd-sdk-javascript/grpc'

const prov = await discover(process.env.ISSUER!)
// No audience: auth's gRPC accepts only a token whose aud is the client_id.
const control = privateKeyJwt({
  tokenEndpoint: prov.token_endpoint,
  clientId: process.env.CONTROL_CLIENT_ID!, // EnsureControlClient's oauth_client_id
  privateKeyPkcs8Pem: process.env.CONTROL_PRIVATE_KEY!,
})
const auth = authGrpc(
  authGrpcTransport({
    address: process.env.AUTH_GRPC_ADDR!, // e.g. auth.internal:50051
    credentials: control,
    tls: {
      ca: readFileSync(process.env.AUTH_CA_FILE!),
      cert: readFileSync(process.env.CORE_CERT_FILE!),
      key: readFileSync(process.env.CORE_KEY_FILE!),
    },
  }),
)

// The PDP: a failure is a deny too, with decision.error set.
const decision = await auth.authorize('tenant:read', `mrn:auth:${tenantSlug}::tenant/${tenantId}`)
if (!decision.allowed) throw forbidden()

// A control-plane RPC.
const { tenant } = await auth.control.tenants.getTenant({ tenantId })
```

Every call has a 30 s deadline by default (`timeoutMs`). Auth cancels at 60 s.

## Authorize

`authorize(action, resource, principal?)` never rejects. It resolves a
`Decision`:

| Field | Meaning |
|---|---|
| `allowed` | `true` only when auth answered allow |
| `reason`, `policyVersion`, `matchedStatements` | auth's explanation, the evaluated policy version, and the deciding statement ids |
| `error` | the `ConnectError` when auth could not answer; `allowed` is then `false` |
| `unavailable` | `true` when auth answered `Unavailable`: fail closed, retry with backoff |

Without `principal`, auth judges the caller. To ask about another principal of
your tenant, pass `{ type: 'service', id: '<service name>' }` or
`{ type: 'user', id: '<user uuid>' }`. Your policy needs `policy:decision:query`
on that principal, or the decision is a deny whose `error.code` is
`Code.PermissionDenied`.

## Policy bundle

```ts
const bundles = auth.policyBundle() // { intervalMs: 30_000, maxStaleMs: 120_000 }
bundles.start() // refresh now and every 30 s; the timer does not keep Node alive
// on iam.policy.updated, iam.service.policy.assigned, iam.service.policy.removed:
await bundles.refresh()

const { bundle, etag } = bundles.current() // bundle.policies: the policy documents
```

- **Conditional refreshes.** Each refresh sends the last ETag, so an unchanged
  bundle costs a `not_modified` answer.
- **Staleness.** A failed refresh keeps the last bundle until `maxStaleMs`
  after the last success. After that, `current()` throws `StaleBundleError`;
  treat it as a deny. Its `lastError` holds the last refresh failure.
- **Control plane only.** Auth serves `GetMyPolicyBundle` only with the
  control plane on (IAM-031).

## Control plane

`auth.control` holds `setup`, `tenants`, `tenantSettings`, `services`, `apis`,
`permissions`, `policies`, `roles`, `clients`, `workloadIdentity` and
`introspection`. Each method takes the request message as a plain object and
rejects with a `ConnectError`. Retry only `Code.Unavailable` and
`Code.ResourceExhausted`, with backoff (core.md §7 and §9).

**Bootstrap.** Bootstrap runs before core's control client exists, so it
authenticates with `SETUP_BOOTSTRAP_TOKEN` instead of a bearer. Build a
transport without `credentials`, and pass the token per call:

```ts
import { authGrpc, authGrpcTransport, withSetupToken } from '@maintainerd/maintainerd-sdk-javascript/grpc'

const boot = authGrpc(authGrpcTransport({ address, tls }))
const opts = withSetupToken(process.env.SETUP_BOOTSTRAP_TOKEN!)
const status = await boot.control.setup.getSetupStatus({}, opts)
if (!status.isSetupComplete) {
  const tenant = await boot.control.setup.createTenant({ name: 'platform', displayName: 'Platform' }, opts)
  // RegisterControlService, EnsureControlClient, …, CreateAdmin, CompleteSetup (core.md §3)
}
```
