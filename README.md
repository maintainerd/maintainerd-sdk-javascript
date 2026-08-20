# @maintainerd/sdk

> The **isomorphic** JavaScript/TypeScript SDK for maintainerd — auth (OAuth2
> login, M2M credentials, token verification) and API access. Works in **both**
> browsers and **Node.js**, and is **framework-agnostic** (pure JS — no React,
> no hooks). Auth is written once here so no app rewrites it.

The browser counterpart to the Go [`maintainerd-sdk`](https://github.com/maintainerd/maintainerd-sdk):
same job (**call** maintainerd + verify identity), for the JS runtime.

## Do you need a "kit" for the frontend too?

**No.** The Go **kit** is a *service* framework (config, logging, server, PEP) —
backend concerns. A frontend's repeating auth is **client-side OAuth**, which is
the SDK's job. And by staying **framework-agnostic** (no React hooks, no
Vue/Svelte specifics), this one package works with any framework. A shared **UI /
design-system** library would be a separate concern (a `maintainerd-ui` repo),
not an auth kit.

## Two entry points (that's how it's isomorphic)

| Import | Runs in | Contains |
|--------|---------|----------|
| `@maintainerd/sdk` | **browser + Node** | `clientCredentials`, `privateKeyJwt`, `staticToken` (M2M auth), `TokenVerifier` (JWKS), `discover`, `ApiClient` |
| `@maintainerd/sdk/browser` | **browser only** | `OAuthClient` (interactive login: PKCE + redirects), `sessionTokenStore` — plus a re-export of the core |

The isomorphic core touches no browser globals; the interactive login (which
needs `window` + `sessionStorage`) is isolated in `/browser`, so importing the
core in Node never breaks.

## Frontend — log a user in (browser)

```ts
import { OAuthClient, ApiClient } from '@maintainerd/sdk/browser'

const auth = new OAuthClient({
  issuer: 'https://identity.auth.maintainerd.local',   // OIDC issuer
  clientId: CONSOLE_OAUTH_CLIENT_ID,                    // console_oauth_client_id from core setup
  redirectUri: 'https://console.maintainerd.local/auth/callback',
  audience: 'https://core.maintainerd.local',           // the API audience
})
// not signed in?  → auth.login();  on /auth/callback → await auth.handleCallback()

const api = new ApiClient({ baseUrl: '/api/v1', getToken: () => auth.getAccessToken(), onUnauthorized: () => auth.login() })
const tenants = await api.get('/tenants')
```

## Backend — a Node service authenticating (M2M) + verifying tokens

```ts
import { privateKeyJwt, TokenVerifier, ApiClient, discover } from '@maintainerd/sdk'

const oidc = await discover('https://identity.auth.maintainerd.local')

// call another service AS this service (RFC 7523 private_key_jwt)
const creds = privateKeyJwt({
  tokenEndpoint: oidc.token_endpoint,
  clientId: MY_CLIENT_ID,
  privateKeyPkcs8Pem: MY_PRIVATE_KEY,   // PKCS#8 PEM
  audience: 'https://core.maintainerd.local',
})
const api = new ApiClient({ baseUrl: CORE_API, getToken: () => creds.token() })

// verify incoming tokens (this service as a resource server)
const verifier = new TokenVerifier({ jwksUri: oidc.jwks_uri, issuer: oidc.issuer, audience: MY_AUDIENCE })
const claims = await verifier.verify(bearerToken) // → { subject, tenant, scopes, claims }
```

## Two token-delivery modes (matching auth)

Auth issues tokens two ways; the SDK does both, chosen per `OAuthClient`:

- **`tokenDelivery: 'bearer'`** (default) — tokens come back in the response body;
  the SDK stores them and attaches `Authorization: Bearer <token>`. Use
  `ApiClient({ getToken })`.
- **`tokenDelivery: 'cookie'`** — the SDK sends `X-Token-Delivery: cookie`; auth
  sets httpOnly, Secure `__Host-access_token` / `__Host-id_token` /
  `__Secure-refresh_token` cookies; the app never touches the tokens. Use
  `ApiClient({ withCredentials: true })`. The most secure option for a
  same-origin SPA — a script can't read an httpOnly cookie.

```ts
const auth = new OAuthClient({ /* … */, tokenDelivery: 'cookie' })
const api  = new ApiClient({ baseUrl: '/api/v1', withCredentials: true, onUnauthorized: () => auth.login() })
const me   = await auth.userInfo() // confirms the server-side (cookie) session
```

## Full OAuth surface for third-party apps

- **Login**: `OAuthClient.login()` / `handleCallback()` — authorization_code + PKCE.
- **Session**: `getAccessToken()`, `isAuthenticated()`, `userInfo()`, `logout()`.
- **M2M** (backend): `clientCredentials`, `privateKeyJwt`.
- **Verify**: `TokenVerifier` (local JWKS) — or `introspect()` (RFC 7662) to ask auth.
- **Revoke**: `revoke()` (RFC 7009).
- **Discovery**: `discover()`.

## Security

Written to the same bar as maintainerd-auth:

- **PKCE** (S256) on every login; **`state`** for CSRF (constant-time compared);
  **`nonce`** + full **id_token verification** (signature via JWKS + `iss`/`aud`/
  `exp`/`nonce`) in bearer mode.
- **`TokenVerifier`** is **RS256-only** (rejects `alg: none` / HS-family — no alg
  confusion), verifies signature, `exp`/`nbf` (with clock-skew leeway), `iss`,
  and `aud` (string or array). Rotates keys on a `kid` miss.
- httpOnly cookie mode keeps tokens out of JS entirely.
- Covered by tests (`vitest`): PKCE vectors, verifier rejection paths, CSRF, and
  the cookie-mode contract.

## Zero runtime dependencies
Uses only `fetch` + Web Crypto (`crypto.subtle`), available in browsers and
Node ≥ 18. RS256 throughout (auth's signing algorithm).

## Install & build

```bash
npm install @maintainerd/sdk
```

Ships dual ESM + CJS with type declarations and subpath exports. Build locally:
`npm run build` (tsup) · typecheck: `npm run typecheck`.

License: Apache-2.0.
