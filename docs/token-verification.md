# Token verification

If your service **receives** a maintainerd access token (from a browser app or
another service), you must verify it before trusting a single claim. There are two
ways: verify **locally** against the JWKS (fast, offline, recommended for every
request) or ask auth **remotely** via introspection (authoritative for revocation).

## Local verification — `TokenVerifier`

`TokenVerifier` validates an RS256 or PS256 access token against auth's published JWKS and checks the
standard claims. It caches the JWKS and refetches it on a `kid` miss (at most once
every 10 seconds).

<!-- snippet: token-verification/verifier -->
```ts
import { TokenVerifier, discover } from '@maintainerd/maintainerd-sdk-javascript'

const oidc = await discover(process.env.ISSUER!)

const verifier = new TokenVerifier({
  jwksUri: oidc.jwks_uri,
  issuer: oidc.issuer,           // required — auth's APP_PUBLIC_HOSTNAME (the API host)
  audience: process.env.MY_AUD,  // required — auth signs every app's tokens with one key; aud keeps theirs out
  expectedTenant: process.env.MY_TENANT_ID, // optional, recommended — accept only this tenant's tokens
  leewaySeconds: 60,             // optional clock-skew tolerance (default 60)
})

const result = await verifier.verify(bearerToken)
// result: { subject, tenant, scopes, permissions, claims }
```

A DPoP request (`Authorization: DPoP <token>`) carries a DPoP-bound token: pass the
proof and the request too. A plain bearer token sent this way is refused.

<!-- snippet: token-verification/dpop -->
```ts
await verifier.verify(token, { proof: req.headers.dpop, method: req.method, url: `https://${req.headers.host}${req.url}` })
```

### What it returns

| Field | Type | Source |
|-------|------|--------|
| `subject` | `string` | the `sub` claim (the user or service id) |
| `tenant` | `string \| undefined` | the `tenant_id` claim: the tenant UUID (multi-tenant isolation) |
| `scopes` | `string[]` | the `scope` claim, space-split |
| `permissions` | `string[]` | the `permissions` array auth mints from the caller's roles |
| `claims` | `object` | the full decoded payload |

### What it enforces (and rejects)

- **RS256 / PS256 only.** Any other `alg` — including `none` and the HS family — is rejected
  outright. This closes the classic algorithm-confusion attack.
- **Signature.** Verified against the matching JWKS key (by `kid`). A tampered
  payload fails. If no key matches the `kid`, it refreshes the JWKS (one fetch at a
  time, at most once every 10s), then throws.
- **Expiry / not-before.** `exp` is required; `exp` and `nbf` are checked with `leewaySeconds` tolerance.
- **Issuer / audience.** Both are required; a mismatch throws.
- **Tenant (optional, recommended for resource servers).** Every tenant's tokens share
  auth's issuer and signing keys, so a resource server that serves one tenant should set
  `expectedTenant` to that tenant's UUID. A token whose `tenant_id` is missing or
  different then throws like any invalid token. Unset, any tenant's token for your
  audience passes.
- **Token type.** Only access tokens pass: the header must be `typ: at+jwt`
  (RFC 9068) and `token_type` must be `access_token` or `DPoP`. ID, refresh and
  back-channel logout tokens are refused.
- **DPoP.** A token with `cnf.jkt` is refused unless `verify` gets a valid RFC 9449 proof
  for this request (`htm`, `htu`, `iat`, `ath`, key thumbprint, no replay). Replay is
  tracked per process; pass `replayCache` (e.g. Redis `SET NX` with an expiry) so
  replicas share it.
  `aud` may be a string or an array.
- **Malformed input.** A non-three-part JWT throws.

Every failure throws; a resolved promise means the token is valid. Authorize on
`permissions` (what the caller holds). `scopes` is only what the client was allowed
to ask for, an operator-edited list, so it must not grant on its own:

<!-- snippet: token-verification/authorize -->
```ts
const { tenant, permissions } = await verifier.verify(token)
if (tenant !== requestTenantId) throw forbidden() // tenant_id is the tenant UUID
if (!permissions.includes('core:write')) throw forbidden()
```

### Key rotation

You construct **one** `TokenVerifier` and reuse it. It fetches the JWKS on first
use, caches keys by `kid`, and — when a token arrives with an unknown `kid` (a
rotation) — re-fetches before failing. Concurrent misses share one fetch, and
fetches are at least 10s apart, so forged tokens with random `kid`s cannot turn
your API into a JWKS request amplifier. No restart needed when auth rotates keys.

## Introspection & revocation

### Introspect — RFC 7662

Ask auth directly whether a token is active. This reflects **revocation** in real
time (local verification can't — a JWT is valid until it expires). Use it for
high-value operations or opaque tokens.

<!-- snippet: token-verification/introspect -->
```ts
import { introspect, discover } from '@maintainerd/maintainerd-sdk-javascript'

const oidc = await discover(process.env.ISSUER!)

// Auth advertises it in discovery ({issuer}/api/v1/oauth/introspect) and requires
// client authentication: a confidential client of the same tenant.
const info = await introspect(token, {
  introspectionEndpoint: oidc.introspection_endpoint!,
  clientId: process.env.CLIENT_ID!,
  clientSecret: process.env.CLIENT_SECRET!,
})
if (!info.active) throw new Error('token revoked or expired')
```

The result is the introspection response — `{ active, sub, scope, exp, ... }`.

> **Local vs remote:** verify **locally** on every request (cheap, offline); reach
> for **introspection** when you must honor revocation immediately.

### Revoke — RFC 7009

Invalidate a token at auth (e.g. on logout for a confidential client).

<!-- snippet: token-verification/revoke -->
```ts
import { revoke } from '@maintainerd/maintainerd-sdk-javascript'

await revoke(refreshToken, 'refresh_token', {
  revocationEndpoint: oidc.revocation_endpoint!,
  clientId: process.env.CLIENT_ID!,
  clientSecret: process.env.CLIENT_SECRET!,
})
```

`tokenTypeHint` is `'access_token'` or `'refresh_token'`.

Next: [api-client](./api-client.md) · [security](./security.md)
