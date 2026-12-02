# Browser authentication

`OAuthClient` (from `@maintainerd/maintainerd-sdk-javascript/browser`) implements the OAuth2
**authorization-code flow with PKCE** against the maintainerd identity app. It
handles the redirect dance, CSRF/replay protection, token storage, refresh,
userinfo, and logout for you.

## The flow, end to end

```
 your SPA                         identity app (auth)
 ────────                         ───────────────────
 login()  ──── redirect ────────►  user signs in
                                        │
        ◄─── redirect w/ code ──────────┘
 handleCallback()  ── code+PKCE ─►  token endpoint
        ◄──────── tokens ───────────────┘
 getAccessToken() → attach to your API calls
```

1. **`login(returnTo?)`** generates a PKCE `code_verifier`/`code_challenge`, a
   `state` (CSRF), and a `nonce` (replay), stashes them in `sessionStorage`, and
   redirects the browser to auth's `authorization_endpoint`.
2. The user authenticates; auth redirects back to your `redirectUri` with `?code&state`.
3. **`handleCallback(url?)`** validates `state` (constant-time compare), exchanges
   the `code` + `code_verifier` at the token endpoint, verifies the `id_token`
   (signature + `iss`/`aud`/`exp`/`nonce`) in bearer mode, stores the tokens, and
   returns `{ returnTo }` so you can send the user back where they started.

## Construct the client

```ts
import { OAuthClient } from '@maintainerd/maintainerd-sdk-javascript/browser'

export const auth = new OAuthClient({
  issuer: 'https://identity-api.auth.maintainerd.local', // auth's APP_PUBLIC_HOSTNAME (API host), not the login UI host
  clientId: 'mtd_console_xxx',
  redirectUri: `${location.origin}/auth/callback`,
  scopes: ['openid', 'profile', 'email', 'core:read'], // optional
  audience: 'https://core.maintainerd.local',           // optional; the API you'll call
  postLogoutRedirectUri: `${location.origin}/goodbye`,  // optional
  tokenDelivery: 'bearer',                               // 'bearer' (default) | 'cookie'
})
```

See the [configuration reference](./configuration.md#oauthclient) for every field.

## Guarding your app

```ts
export async function requireAuth() {
  if (!auth.isAuthenticated()) {
    await auth.login()          // remembers the current path, redirects to auth
    return false                // navigation is underway
  }
  return true
}
```

`login()` defaults `returnTo` to the current `location.pathname + search`, so the
user lands back exactly where they were.

## The callback route

```ts
// pages/auth/callback (runs once, on the redirect back)
import { auth } from '../auth'

const { returnTo } = await auth.handleCallback()
location.replace(returnTo ?? '/')
```

`handleCallback()` reads `window.location` by default; pass an explicit URL if you
route differently: `auth.handleCallback(myUrl)`.

## Calling your API

```ts
import { ApiClient } from '@maintainerd/maintainerd-sdk-javascript/browser'

const api = new ApiClient({
  baseUrl: '/api/v1',
  getToken: () => auth.getAccessToken(), // auto-refreshes when near expiry
  onUnauthorized: () => auth.login(),    // 401 → re-authenticate
})

const me = await api.get('/me')
```

`getAccessToken()` returns the current access token, transparently refreshing it
with the stored `refresh_token` when it is expired or about to expire. Parallel
callers share one refresh (auth rotates refresh tokens and refuses a reused one).
If auth refuses the refresh (e.g. the session was revoked), it clears the session
and returns `null` — pair it with `onUnauthorized` to bounce the user back to
login. A network or server error rejects instead and keeps the session, so a
flaky connection does not log the user out.

## Userinfo

```ts
const profile = await auth.userInfo() // GET the OIDC userinfo endpoint
// → { sub, email, name, ... } or null if not authenticated
```

## Logout

```ts
await auth.logout()
```

Clears local tokens and redirects to auth's `end_session_endpoint` (RP-initiated
logout). If auth exposes no end-session endpoint, it falls back to
`postLogoutRedirectUri` (or just clears local state if that is unset too).

## Token-delivery modes

maintainerd-auth can return tokens two ways. Choose with `tokenDelivery`.

### `bearer` (default)

Tokens come back in the token-endpoint response body. The SDK stores them (see
below) and you attach `Authorization: Bearer <token>` to API calls via
`ApiClient({ getToken })`. Works cross-origin. The `id_token` is fully verified.

### `cookie` — same-origin apps only

The SDK sends `X-Token-Delivery: cookie` on the code exchange. Auth responds by
setting httpOnly, `Secure` cookies — `__Host-access_token`, `__Host-id_token`,
`__Secure-refresh_token`.

Cookie mode works **only when the app is served from the issuer's origin** (auth's
own host, or the same reverse proxy): auth's CORS is never credentialed and the
`__Host-` cookies are host-only. `OAuthClient` throws at construction when the
page's origin differs from the issuer's. Auth also still returns the tokens in the
response body, so cookie mode does not hide them from injected script today.
Cross-domain SPAs use bearer mode (tokens in memory) or a backend-for-frontend.

```ts
const auth = new OAuthClient({ /* ... */, tokenDelivery: 'cookie' })
const api  = new ApiClient({ baseUrl: '/api/v1', withCredentials: true }) // send cookies
```

In cookie mode:
- `getAccessToken()` returns `null` and `isAuthenticated()` returns `false` — the
  SDK genuinely has no token. Use `await auth.userInfo()` (which sends the cookie)
  to confirm the session.
- Set `withCredentials: true` on the `ApiClient`.

## Token storage (bearer mode)

By default tokens live **in memory**: a reload loses them, and the next `login()`
is usually a silent SSO through auth's session. This keeps the long-lived refresh
token out of reach of an XSS bug. `sessionTokenStore()` survives reloads, but any
script on your origin can read the refresh token from it. For high-value apps use a
backend-for-frontend. Override:

```ts
import { OAuthClient, sessionTokenStore } from '@maintainerd/maintainerd-sdk-javascript/browser'
import { memoryTokenStore } from '@maintainerd/maintainerd-sdk-javascript'

new OAuthClient({ /* ... */, store: memoryTokenStore() })      // the default (lost on reload)
new OAuthClient({ /* ... */, store: sessionTokenStore('my.k') }) // sessionStorage, readable by XSS
```

Implement the `TokenStore` interface yourself for any other backing (see
[configuration](./configuration.md#tokenstore)). In **cookie mode** the store is
unused — auth holds everything.

## Security notes

- Every login uses **PKCE (S256)** — no client secret in the browser.
- `state` is verified with a **constant-time** comparison to resist CSRF.
- The `id_token` is verified against the JWKS with a `nonce` check to resist
  replay/token-injection.

See [security](./security.md) for the full model.
