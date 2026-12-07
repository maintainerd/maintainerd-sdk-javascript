# @maintainerd/maintainerd-sdk-javascript — Developer Documentation

The official JavaScript/TypeScript SDK for **maintainerd**. Use it from a browser
SPA, a Node.js backend, or any other JavaScript runtime (Deno, Bun, edge/workers)
that ships `fetch` and Web Crypto. It is **framework-agnostic** — no React, Vue,
or Svelte bindings — so it drops into any stack.

## What this SDK does

| Capability | Use it for | Guide |
|------------|-----------|-------|
| Browser login (OAuth2 + PKCE) | Sign a human into your SPA against the maintainerd identity app | [browser-auth](./browser-auth.md) |
| Machine-to-machine tokens | A backend service authenticating **as itself** to call maintainerd APIs | [backend-auth](./backend-auth.md) |
| Token verification | Protect **your own** API by validating incoming maintainerd JWTs | [token-verification](./token-verification.md) |
| API client | A thin `fetch` wrapper that attaches the token and handles 401s | [api-client](./api-client.md) |
| Introspection / revocation | Ask auth whether a token is active (RFC 7662) or revoke one (RFC 7009) | [token-verification](./token-verification.md#introspection--revocation) |
| OIDC discovery | Resolve auth's endpoints from its issuer URL | [configuration](./configuration.md#discovery) |
| PDP, policy bundle, control plane (Node) | Ask auth's PDP, cache your policy bundle, drive auth's control-plane gRPC as core | [pdp-and-control-plane](./pdp-and-control-plane.md) |

## Guides

1. **[Getting started](./getting-started.md)** — install, the two entry points, first login, first verified request.
2. **[Browser authentication](./browser-auth.md)** — the OAuth2 authorization-code + PKCE flow, both token-delivery modes, refresh, logout, userinfo.
3. **[Backend authentication](./backend-auth.md)** — `client_credentials` and `private_key_jwt` for service-to-service auth.
4. **[Token verification](./token-verification.md)** — validate JWTs locally against the JWKS, or remotely via introspection; revoke tokens.
5. **[API client](./api-client.md)** — making authenticated requests, both bearer and cookie modes.
6. **[Configuration reference](./configuration.md)** — every config object, field by field.
7. **[Security model](./security.md)** — what the SDK enforces and why, plus your responsibilities.
8. **[PDP and control plane](./pdp-and-control-plane.md)** — the Node-only `/grpc` entry: `authorize`, the policy bundle and auth's control-plane services.

## Requirements

- **Runtime**: any environment with the global `fetch` and Web Crypto (`crypto.subtle`).
  - Browsers: all evergreen browsers.
  - Node.js: **≥ 18** (native `fetch`; use ≥ 20 LTS for production).
- **Zero runtime dependencies** — the SDK pulls in nothing at install time.
- **Module formats**: ships both ESM and CommonJS with TypeScript declarations.

## Mental model

maintainerd-auth is the **identity provider** (the OAuth2/OIDC issuer). This SDK is
a **client** of it. There are three distinct jobs, and you pick the ones you need:

- **Get a token for a user** → browser login (`OAuthClient`).
- **Get a token for a service** → M2M credentials (`privateKeyJwt` / `clientCredentials`).
- **Trust a token someone sent you** → `TokenVerifier` (local) or `introspect` (remote).

You never implement OAuth by hand, and you never trust a token without verifying it.
