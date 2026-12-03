# Configuration reference

Every configuration object the SDK accepts, field by field. `?` marks optional
fields. `fetch?` appears on most configs — inject a custom `fetch` for tests,
tracing, or non-standard runtimes; it defaults to the global `fetch`.

## `OAuthClient` — `OAuthConfig`

`import { OAuthClient } from '@maintainerd/maintainerd-sdk-javascript/browser'`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `issuer` | `string` | — (required) | The identity app's OIDC issuer URL. |
| `clientId` | `string` | — (required) | The OAuth client id for this app. |
| `redirectUri` | `string` | — (required) | Where auth redirects back after login. Must match a registered redirect URI. |
| `scopes` | `string[]` | `['openid','profile','email']` | Requested scopes. |
| `audience` | `string` | — | The API/resource the access token is for. |
| `postLogoutRedirectUri` | `string` | — | Where to land after logout when there's no end-session endpoint. |
| `tokenDelivery` | `'bearer' \| 'cookie'` | `'bearer'` | How auth returns tokens. See [browser-auth](./browser-auth.md#token-delivery-modes). |
| `verifyIdToken` | `boolean` | `true` | Verify the `id_token` signature + claims in bearer mode. Leave on. |
| `store` | `TokenStore` | `memoryTokenStore()` | Where bearer tokens are kept. `sessionTokenStore()` survives reloads but is readable by XSS. |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

Required constructor fields (`issuer`, `clientId`, `redirectUri`) are validated —
an empty value throws immediately.

## `ApiClient` — `ApiClientConfig`

`import { ApiClient } from '@maintainerd/maintainerd-sdk-javascript'`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `baseUrl` | `string` | — (required) | Prepended to every request path. |
| `getToken` | `() => Promise<string \| null>` | — | Returns the bearer token per request; `null` → no auth header. |
| `withCredentials` | `boolean` | `false` | Send cookies (`credentials: 'include'`) — use for cookie mode. |
| `onUnauthorized` | `() => void` | — | Called when a response is `401`. |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

## `TokenVerifier` — `VerifyConfig`

`import { TokenVerifier } from '@maintainerd/maintainerd-sdk-javascript'`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `jwksUri` | `string` | — (required) | Auth's JWKS endpoint (from discovery). |
| `issuer` | `string` | — (required) | The token's `iss` must match: auth's `APP_PUBLIC_HOSTNAME` (discovery `issuer`). |
| `audience` | `string` | — (required) | The token's `aud` must contain it: your API's identifier. |
| `expectedTenant` | `string` | — | Optional. The access token's `tenant_id` must equal it (recommended for resource servers). |
| `leewaySeconds` | `number` | `60` | Clock-skew tolerance for `exp`/`nbf`. |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

`verify(token, dpop?)` resolves to `VerifiedToken`: `{ subject?, tenant?, scopes: string[], permissions: string[], claims }`.
The constructor throws if `issuer` or `audience` is missing.

## `privateKeyJwt` — `PrivateKeyJwtConfig`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `tokenEndpoint` | `string` | — (required) | Auth's token endpoint. |
| `clientId` | `string` | — (required) | The service's client id. |
| `privateKeyPkcs8Pem` | `string` | — (required) | RSA private key, **PKCS#8 PEM**. |
| `keyId` | `string` | — | `kid` of the registered public JWK. |
| `audience` | `string` | — | Target resource/API. |
| `scopes` | `string[]` | — | Requested scopes. |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

## `clientCredentials` — `ClientCredentialsConfig`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `tokenEndpoint` | `string` | — (required) | Auth's token endpoint. |
| `clientId` | `string` | — (required) | The service's client id. |
| `clientSecret` | `string` | — (required) | The service's client secret. |
| `audience` | `string` | — | Target resource/API. |
| `scopes` | `string[]` | — | Requested scopes. |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

## `introspect` — `IntrospectionConfig`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `introspectionEndpoint` | `string` | — (required) | RFC 7662 endpoint. |
| `clientId` | `string` | — (required) | Caller's client id. |
| `clientSecret` | `string` | — | Caller's client secret (for confidential clients). |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

Returns `IntrospectionResult`: `{ active, scope?, sub?, aud?, iss?, exp?, iat?, ... }`.

## `revoke` — `RevocationConfig`

`revoke(token, tokenTypeHint, cfg)` where `tokenTypeHint` is `'access_token' | 'refresh_token'`.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `revocationEndpoint` | `string` | — (required) | RFC 7009 endpoint. |
| `clientId` | `string` | — (required) | Caller's client id. |
| `clientSecret` | `string` | — | Caller's client secret. |
| `fetch` | `typeof fetch` | global `fetch` | Injectable fetch. |

## `TokenStore` / `TokenSet`

The persistence interface for bearer-mode tokens (unused in cookie mode).

```ts
interface TokenSet {
  access_token: string
  token_type: string
  expires_at: number      // epoch milliseconds
  refresh_token?: string
  id_token?: string
  scope?: string
}

interface TokenStore {
  get(): TokenSet | null
  set(tokens: TokenSet | null): void  // set(null) clears
}
```

Built-in stores: `sessionTokenStore(key?)` (from `/browser`) and `memoryTokenStore()`
(from the core). Implement the interface for any other backing.

## Discovery

`discover(issuer, fetch?)` fetches `<issuer>/.well-known/openid-configuration` and
returns an `OidcProvider`:

```ts
interface OidcProvider {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  userinfo_endpoint?: string
  end_session_endpoint?: string
  introspection_endpoint?: string
  revocation_endpoint?: string
}
```

An empty issuer throws; a non-2xx response throws. Use the returned endpoints to
configure the verifier and credentials so nothing is hardcoded.
