# @maintainerd/maintainerd-sdk-javascript

> The official JavaScript/TypeScript SDK for **maintainerd** — OAuth2/OIDC login,
> machine-to-machine credentials, token verification, and API access.
> **Isomorphic** (browsers **and** Node.js), **framework-agnostic** (pure JS — no
> React/Vue/Svelte specifics), **zero runtime dependencies**.

Write your auth once and reuse it across every app that talks to maintainerd.

```bash
npm install @maintainerd/maintainerd-sdk-javascript
```

## Features

- **Browser login** — OAuth2 `authorization_code` + **PKCE** against the identity
  app, with automatic token refresh, logout, and userinfo.
- **Two token-delivery modes** — **bearer** (token in body → `Authorization`
  header, kept in memory by default) and **cookie** (httpOnly `__Host-*`
  cookies, same-origin apps only), matching how maintainerd-auth issues tokens.
- **Machine-to-machine** — `client_credentials` and `private_key_jwt` (RFC 7523)
  for backend services authenticating as themselves.
- **Token verification** — validate maintainerd JWTs locally against the JWKS
  (RS256), or remotely via **introspection** (RFC 7662). **Revocation** (RFC 7009)
  included.
- **API client** — a small fetch wrapper that attaches the token and surfaces 401s.
- **OIDC discovery** — resolve auth's endpoints from its issuer.
- **PDP and control plane (Node)** — `authorize()` against auth's PDP (a failure
  is a deny), a policy-bundle cache with ETags, and typed gRPC clients for the
  control-plane services maintainerd core drives
  ([guide](./docs/pdp-and-control-plane.md)).

## Entry points

The interactive login needs `window`/`sessionStorage`; the gRPC clients need
Node's `http2`; everything else is isomorphic. So the package is split so Node
never imports browser globals and browsers never import gRPC:

| Import | Runs in | Contains |
|--------|---------|----------|
| `@maintainerd/maintainerd-sdk-javascript` | **browser + Node** | `clientCredentials`, `privateKeyJwt`, `staticToken`, `TokenVerifier`, `introspect`, `revoke`, `discover`, `ApiClient` |
| `@maintainerd/maintainerd-sdk-javascript/browser` | **browser only** | `OAuthClient` (interactive login), `sessionTokenStore` — plus a re-export of the core |
| `@maintainerd/maintainerd-sdk-javascript/grpc` | **Node ≥ 20 only** | `authGrpc`, `authGrpcTransport` (auth's PDP, policy bundle and control plane over mutual TLS), `withSetupToken`. Needs the optional peers `@bufbuild/protobuf`, `@connectrpc/connect` and `@connectrpc/connect-node` |

## Quick start

### Frontend — sign a user in

```ts
import { OAuthClient, ApiClient } from '@maintainerd/maintainerd-sdk-javascript/browser'

const auth = new OAuthClient({
  issuer: 'https://identity-api.auth.maintainerd.local', // OIDC issuer = auth's APP_PUBLIC_HOSTNAME (API host)
  clientId: CONSOLE_OAUTH_CLIENT_ID,                    // from maintainerd setup
  redirectUri: 'https://console.maintainerd.local/auth/callback',
  audience: 'https://core.maintainerd.local',           // the API you'll call
})

// guard:  if (!auth.isAuthenticated()) await auth.login()
// callback route:  const { returnTo } = await auth.handleCallback()

const api = new ApiClient({
  baseUrl: '/api/v1',
  getToken: () => auth.getAccessToken(),
  onUnauthorized: () => auth.login(),
})
const tenants = await api.get('/tenants')
```

### Backend (Node) — authenticate as a service + verify tokens

<!-- snippet: readme/backend -->
```ts
import { privateKeyJwt, TokenVerifier, ApiClient, discover } from '@maintainerd/maintainerd-sdk-javascript'

const oidc = await discover('https://identity-api.auth.maintainerd.local') // the issuer, not the login UI host

const creds = privateKeyJwt({
  tokenEndpoint: oidc.token_endpoint,
  clientId: MY_CLIENT_ID,
  privateKeyPkcs8Pem: MY_PRIVATE_KEY,        // PKCS#8 PEM
  audience: 'https://core.maintainerd.local',
})
const api = new ApiClient({ baseUrl: CORE_API, getToken: () => creds.token() })

const verifier = new TokenVerifier({ jwksUri: oidc.jwks_uri, issuer: oidc.issuer, audience: MY_AUDIENCE })
const claims = await verifier.verify(bearerToken) // { subject, tenant (tenant_id), scopes, permissions, claims }
```

## Two token-delivery modes

- **`tokenDelivery: 'bearer'`** (default) — tokens returned in the body; the SDK
  keeps them in memory (pass `store: sessionTokenStore()` to survive reloads, at
  the cost of exposing the refresh token to XSS) and sends
  `Authorization: Bearer …`. Pair with `ApiClient({ getToken })`. Parallel calls
  at expiry share one refresh.
- **`tokenDelivery: 'cookie'`** — the SDK sends `X-Token-Delivery: cookie`; auth
  sets httpOnly, Secure `__Host-access_token` / `__Host-id_token` /
  `__Secure-refresh_token` cookies. Pair with `ApiClient({ withCredentials: true })`;
  use `auth.userInfo()` to confirm the session.

Cookie mode works **only when the app is served from the issuer's origin** (auth's
own host, or the same reverse proxy): auth's CORS is never credentialed and the
`__Host-` cookies are host-only. `OAuthClient` throws at construction when the
page's origin differs from the issuer's. Auth also still returns the tokens in the
response body, so cookie mode does not hide them from injected script today.
Cross-domain SPAs use bearer mode (tokens in memory) or a backend-for-frontend.

## Security

- **PKCE** (S256) on every login; **`state`** for CSRF (constant-time compared);
  **`nonce`** + full **id_token verification** (JWKS signature + `iss`/`aud`/`exp`
  /`nonce`) in bearer mode.
- **`TokenVerifier` accepts RS256 and PS256 only** — rejects `alg: none` and HS-family tokens
  (no algorithm-confusion), verifies the signature, a required `exp`, `nbf` (clock-skew
  leeway), the required `iss` and `aud` (string or array), and that the token is an
  access token (ID, refresh and logout tokens are refused). DPoP-bound tokens need
  `verify(token, { proof, method, url })`. Rotates keys on a `kid` miss.
- Bearer tokens live in memory by default; nothing is written to Web Storage
  unless you pass a persistent store.

## Quality

- **100% unit test coverage** (lines / statements / functions) via `vitest`,
  including the security rejection paths (tampered signatures, `alg:none`,
  expired, wrong audience/issuer, CSRF state, nonce replay).
- **Zero runtime dependencies** — only `fetch` + Web Crypto (`crypto.subtle`),
  available in browsers and Node ≥ 18. RS256 throughout.
- Ships **dual ESM + CJS** with type declarations and subpath exports.

```bash
npm run typecheck   # tsc --noEmit
npm run test:cov    # vitest + coverage
npm run build       # tsup → dist/ (esm + cjs + d.ts)
```

### Contract test

The unit tests mock `fetch`. Two suites run the SDK against a real maintainerd-auth
instead, and CI runs both on every PR and nightly (`.github/workflows/contract.yml`):

- `src/contract.test.ts`: discovery; `clientCredentials` and `privateKeyJwt` mints
  for an API audience; `TokenVerifier` (issuer, audience, `expectedTenant`, and
  wrong-audience, wrong-issuer, wrong-tenant and ID-token refusals); introspection
  and revocation; and `OAuthClient` login with code + PKCE, callback, refresh
  rotation, userinfo and logout. The hosted login is played over HTTP, as auth's own
  e2e tests do, not in a browser.
- `src/grpc.contract.test.ts`: the `/grpc` entry over mutual TLS with a
  `privateKeyJwt` control token minted with no audience: `authorize` allow and
  deny, the policy bundle's ETag round trip, a control-plane read, a refused
  call without the token, and an unreachable PDP answering deny.
- `src/docs.contract.test.ts`: every `ts` block in this README and `docs/` marked
  `<!-- snippet: <name> -->` runs as written. Marking a block without running it
  in that suite, or a block that stops working against auth, fails it.

They skip unless `MAINTAINERD_CONTRACT_ISSUER` is set (the gRPC suite also needs
`MAINTAINERD_CONTRACT_GRPC_ADDR`). `contract/up.sh` starts the pinned auth image
from `contract/compose.yml` (needs Docker, openssl and Node) with the control plane
on and a throwaway CA, server and client certificate for its gRPC listener. It
bootstraps auth over gRPC as core does (`SetupService`, through `grpcurl` pinned by
digest), seeds the rest through the management API with credentials generated for
the run, and writes the variables to `contract/.env`:

```bash
contract/up.sh
set -a; . contract/.env; set +a
npx vitest run src/contract.test.ts src/grpc.contract.test.ts src/docs.contract.test.ts
contract/down.sh
```

To use your own auth instead, create an API, an `m2m` client linked to it and note
the tenant UUID, then set `MAINTAINERD_CONTRACT_ISSUER`, `_CLIENT_ID`,
`_CLIENT_SECRET`, `_AUDIENCE` and `_TENANT_ID` (and `NODE_EXTRA_CA_CERTS` for a
local CA). The rest of the variables `contract/seed.mjs` writes (private_key_jwt
client, SPA client, user) are needed for the other cases.

## Documentation

Full developer guides are in [`docs/`](./docs) — getting started, browser auth
(both modes), backend/M2M auth, token verification & introspection, the API
client, the configuration reference, and the security model.

## License

Apache-2.0.
