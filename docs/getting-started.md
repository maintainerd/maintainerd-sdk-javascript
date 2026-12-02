# Getting started

## Install

```bash
npm install @maintainerd/maintainerd-sdk-javascript
# or: pnpm add @maintainerd/maintainerd-sdk-javascript / yarn add @maintainerd/maintainerd-sdk-javascript
```

## The two entry points

The SDK has two import paths so a Node process never pulls in browser-only globals
(`window`, `sessionStorage`):

```ts
// Isomorphic core — safe in browser AND Node.
import {
  clientCredentials, privateKeyJwt, staticToken, anonymous,
  TokenVerifier, introspect, revoke, discover, ApiClient,
  memoryTokenStore,
} from '@maintainerd/maintainerd-sdk-javascript'

// Browser-only — interactive login (needs window + sessionStorage).
import { OAuthClient, sessionTokenStore } from '@maintainerd/maintainerd-sdk-javascript/browser'
```

`@maintainerd/maintainerd-sdk-javascript/browser` re-exports everything in the core, so in a browser app
you can import solely from `/browser` if you prefer.

> **Rule of thumb:** if the code runs in the browser tab, use `/browser`. If it runs
> on a server, use the bare `@maintainerd/maintainerd-sdk-javascript`.

## What you need from maintainerd

Before the SDK can talk to auth, you need three things, all produced when you run
maintainerd **setup** (or created later as OAuth clients):

| Value | What it is | Example |
|-------|-----------|---------|
| **Issuer** | Auth's `APP_PUBLIC_HOSTNAME`: the API host that signs tokens (OIDC issuer). Not the hosted login UI host. | `https://identity-api.auth.maintainerd.local` |
| **Client ID** | The OAuth client registered for your app | `mtd_console_...` |
| **Redirect URI** | Where auth sends the user back after login (browser apps) | `https://console.maintainerd.local/auth/callback` |

For backend M2M you also hold a **private key** (PKCS#8 PEM) or a **client secret**.

## First login (browser)

```ts
import { OAuthClient } from '@maintainerd/maintainerd-sdk-javascript/browser'

export const auth = new OAuthClient({
  issuer: import.meta.env.VITE_ISSUER,
  clientId: import.meta.env.VITE_CLIENT_ID,
  redirectUri: `${location.origin}/auth/callback`,
  audience: import.meta.env.VITE_API_AUDIENCE, // the API you'll call
})
```

Kick off login when the user is unauthenticated:

```ts
if (!auth.isAuthenticated()) await auth.login() // redirects to the identity app
```

Handle the redirect back on your callback route:

```ts
// e.g. /auth/callback page
const { returnTo } = await auth.handleCallback()
location.replace(returnTo ?? '/')
```

That's a complete, secure OAuth2 + PKCE flow. See [browser-auth](./browser-auth.md)
for refresh, logout, userinfo, and the cookie delivery mode.

## First verified request (backend)

```ts
import { TokenVerifier, discover } from '@maintainerd/maintainerd-sdk-javascript'

const oidc = await discover(process.env.ISSUER!)
const verifier = new TokenVerifier({
  jwksUri: oidc.jwks_uri,
  issuer: oidc.issuer,
  audience: process.env.MY_AUDIENCE,
})

// In your request handler, given the bearer token:
const { subject, tenant, scopes, permissions, claims } = await verifier.verify(token)
if (!scopes.includes('core:read') && !permissions.includes('core:read')) throw new Error('forbidden')
```

Next: [browser-auth](./browser-auth.md) · [backend-auth](./backend-auth.md) ·
[token-verification](./token-verification.md)
