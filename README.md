# @maintainerd/sdk (JavaScript / TypeScript)

> The client SDK for maintainerd **frontends** — OAuth2 login, token handling,
> and API access, written **once** so no console rewrites auth.

This is the browser counterpart to the Go [`maintainerd-sdk`](https://github.com/maintainerd/maintainerd-sdk):
same job (**call** maintainerd + verify identity), different runtime.

## Do you need a "kit" for the frontend too?

**No.** The Go **kit** is a *service* framework (config, logging, HTTP/gRPC
server bootstrap, the auth PEP) — things a **backend service** needs. Frontends
aren't services; they're SPAs. The "repeating auth stuff" on the web is
**client-side OAuth** (login redirect, PKCE, token storage/refresh, attaching the
token, route guards) — and that is exactly what a *client SDK* provides. So one
package, this one, covers it.

The only thing a "frontend kit" would ever be is a shared **UI / design-system**
component library (buttons, forms, layout) — a completely separate concern from
auth, and optional. Keep auth here in the SDK; if shared UI becomes worth it,
that's a different repo (e.g. `maintainerd-ui`), not an auth kit.

## What it provides

| Area | Export | What it does |
|------|--------|--------------|
| Login | `OAuthClient` | `authorization_code` + PKCE against the identity app: `login()`, `handleCallback()`, `getAccessToken()` (transparent refresh), `logout()`, `isAuthenticated()`, `getIdClaims()`. |
| Discovery | `discover()` | Resolves the identity app's OIDC endpoints from its issuer. |
| Tokens | `TokenStore`, `sessionTokenStore`, `memoryTokenStore` | Pluggable token persistence. |
| PKCE | `randomString`, `codeChallengeS256` | RFC 7636 helpers (Web Crypto, no deps). |
| API | `ApiClient` | Fetch wrapper that attaches the access token and surfaces 401s. |

Zero runtime dependencies — Web Crypto + `fetch`.

## Usage

```ts
import { OAuthClient, ApiClient } from '@maintainerd/sdk'

const auth = new OAuthClient({
  issuer: 'https://identity.auth.maintainerd.local',   // OIDC issuer
  clientId: CONSOLE_OAUTH_CLIENT_ID,                    // console_oauth_client_id from core setup
  redirectUri: 'https://console.maintainerd.local/auth/callback',
  audience: 'https://core.maintainerd.local',           // core's API audience
  scopes: ['openid', 'profile', 'email'],
})

// gate: if not authenticated → auth.login(); on /auth/callback → auth.handleCallback()
const api = new ApiClient({
  baseUrl: 'https://console.maintainerd.local/api/v1',
  auth,
  onUnauthorized: () => auth.login(),
})
const tenants = await api.get('/tenants')
```

The `clientId` and `audience` are exactly what **core setup** provisions and
saves (`console_oauth_client_id`, the resource-API identifier) — the same
handshake, from the browser side.

## Status

- ✅ OAuth2 authorization_code + PKCE, discovery, token store/refresh, API client.
- ⏳ Optional React adapter (`AuthProvider` + `useAuth` hook + route guard).
- ⏳ Optional same-origin **cookie delivery** mode (matching auth's httpOnly
  `X-Token-Delivery: cookie` when the SPA is served same-origin as the API).
- ⏳ Typed clients for core's API surface (tenants/projects/…).

## Consumers
Every maintainerd frontend (core console, and any future app) depends on this so
auth logic isn't duplicated. Local dev: `npm link` or a workspace.

License: Apache-2.0.
