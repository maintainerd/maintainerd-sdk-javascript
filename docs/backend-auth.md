# Backend authentication (machine-to-machine)

When a **service** (not a human) needs to call a maintainerd API, it authenticates
as itself and gets an access token. The SDK provides two OAuth2 grants, both
exposed as a `Credentials` object with a single method: `token(): Promise<string | null>`.

Tokens are **cached** and reused until they are about to expire, so you can call
`token()` on every request cheaply — it only hits the network when a refresh is due.

## `privateKeyJwt` — RFC 7523 (recommended)

The service holds a private key; auth holds the matching public key. The SDK signs
a short-lived JWT assertion and exchanges it for an access token. No shared secret
ever crosses the wire.

<!-- snippet: backend-auth/private-key-jwt -->
```ts
import { privateKeyJwt, discover } from '@maintainerd/maintainerd-sdk-javascript'

const oidc = await discover(process.env.ISSUER!)

const creds = privateKeyJwt({
  tokenEndpoint: oidc.token_endpoint,
  clientId: process.env.CLIENT_ID!,
  privateKeyPkcs8Pem: process.env.PRIVATE_KEY!, // PKCS#8 PEM (-----BEGIN PRIVATE KEY-----)
  audience: 'https://core.maintainerd.local',   // the API/resource you'll call
  scopes: ['core:read', 'core:write'],          // optional
})

const token = await creds.token()
```

The private key must be **PKCS#8 PEM** for an RSA key (RS256). Keep it in a secret
store / env var — never in source or the browser.

## `clientCredentials` — RFC 6749 §4.4

The classic client-id + client-secret grant. Simpler to set up, but the secret is a
bearer credential you must protect.

<!-- snippet: backend-auth/client-credentials -->
```ts
import { clientCredentials, discover } from '@maintainerd/maintainerd-sdk-javascript'

const oidc = await discover(process.env.ISSUER!)

const creds = clientCredentials({
  tokenEndpoint: oidc.token_endpoint,
  clientId: process.env.CLIENT_ID!,
  clientSecret: process.env.CLIENT_SECRET!,
  audience: 'https://core.maintainerd.local',
  scopes: ['core:read'],
})
```

## Other credential sources

```ts
import { staticToken, anonymous } from '@maintainerd/maintainerd-sdk-javascript'

staticToken('eyJhbGciOi...') // wrap a token you already have (tests, fixed API keys)
anonymous                    // token() → null; for unauthenticated calls
```

## Using credentials with the API client

Any `Credentials` plugs straight into `ApiClient.getToken`:

```ts
import { ApiClient } from '@maintainerd/maintainerd-sdk-javascript'

const api = new ApiClient({
  baseUrl: 'https://core.maintainerd.local/api/v1',
  getToken: () => creds.token(),
})

const tenants = await api.get('/tenants')
```

Because `token()` caches, the client only fetches a fresh token when the cached one
nears expiry — no per-request round-trip to auth.

## Implementing your own `Credentials`

It is just an object with a `token()` method:

```ts
import type { Credentials } from '@maintainerd/maintainerd-sdk-javascript'

const fromVault: Credentials = {
  async token() {
    return await myVault.currentAccessToken()
  },
}
```

Next: [token-verification](./token-verification.md) — validating the tokens your
service **receives**.
