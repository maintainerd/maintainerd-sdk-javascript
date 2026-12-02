# Security model

The SDK is built so the secure path is the default path. This page states what it
enforces for you and what remains **your** responsibility.

## What the SDK enforces

### Browser login

- **PKCE (S256) on every login.** The authorization code is bound to a one-time
  `code_verifier`, so a stolen code is useless. No client secret lives in the browser.
- **CSRF protection via `state`.** A random `state` is generated per login and
  compared on callback with a **constant-time** comparison, so a forged callback is
  rejected before any network call.
- **Replay protection via `nonce` + id_token verification.** In bearer mode the
  `id_token` is verified against the JWKS (signature + `iss` / `aud` / `exp`) and its
  `nonce` must match the one minted at login — defeating token injection/replay.
- **Tokens in memory by default.** Bearer tokens are not written to Web Storage
  unless you pass a persistent store, so an XSS bug cannot lift a stored refresh
  token.
- **Cookie mode is same-origin only.** With `tokenDelivery: 'cookie'` auth sets
  httpOnly `__Host-*` / `__Secure-*` cookies, but it still returns the tokens in the
  response body too, and the mode only works when the app is on the issuer's origin
  (the SDK refuses it otherwise).

### Token verification

- **RS256/PS256 only — algorithm confusion is impossible.** `TokenVerifier` rejects any
  `alg` other than RS256 or PS256, including `none` and the HS family. An attacker cannot
  downgrade a token to an unsigned or symmetric algorithm.
- **Full signature + claim checks.** Signature against the JWKS key by `kid`;
  a required `exp`, `exp`/`nbf` with configurable clock-skew leeway; the required `iss`
  and `aud` (`aud` may be a string or array); access tokens only; DPoP-bound tokens
  only with a valid proof. Any failure throws — a resolved promise means valid.
- **Automatic key rotation.** On an unknown `kid` the JWKS is re-fetched once before
  failing, so key rotation at auth needs no redeploy on your side.

### Transport

- **Zero runtime dependencies.** Nothing but the platform `fetch` and Web Crypto
  (`crypto.subtle`) — no third-party crypto or HTTP library to audit or get a CVE from.

## Your responsibilities

The SDK can't enforce these — you must:

- **Serve over HTTPS.** OAuth, cookies, and bearer tokens all assume TLS. `__Host-`
  cookies require it.
- **Protect service secrets.** Keep client secrets and PKCS#8 private keys in a
  secret store or env vars — never in source, never shipped to the browser. Prefer
  `privateKeyJwt` over `clientCredentials` where you can (no shared secret on the wire).
- **Authorize, don't just authenticate.** A verified token tells you *who* — you must
  still check `permissions` and `tenant` against what the request is allowed to do.
  Do not authorize on `scopes`: that is the client's operator-edited allow-list,
  not what the caller holds:

  ```ts
  const { tenant, permissions } = await verifier.verify(token)
  if (tenant !== requestTenantId) throw forbidden() // tenant isolation (tenant_id UUID)
  if (!permissions.includes('core:write')) throw forbidden() // least privilege
  ```

- **Honor revocation where it matters.** Local verification trusts a JWT until it
  expires. For high-value or logout-sensitive operations, [introspect](./token-verification.md#introspection--revocation)
  the token so a revoked session is rejected immediately.
- **Register exact redirect URIs.** Keep the allow-list tight; never use wildcards.
- **Cross-domain SPAs use bearer mode** with the default in-memory store, or a
  backend-for-frontend for high-value apps. Cookie mode needs the app on the
  issuer's origin.

## Reporting

Found a security issue in the SDK? Please report it privately to the maintainers
rather than opening a public issue.
