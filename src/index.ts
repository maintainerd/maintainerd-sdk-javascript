// @maintainerd/maintainerd-sdk-javascript — the ISOMORPHIC core. Works in browsers AND Node.js.
// No browser-only globals (window / sessionStorage) are touched here.
//
// - credentials: M2M auth (clientCredentials, privateKeyJwt) + staticToken
// - verify:      validate maintainerd tokens against the JWKS (resource server)
// - discovery:   resolve auth's OIDC endpoints from its issuer
// - apiClient:   fetch wrapper that attaches the token
//
// The interactive browser login (OAuth2 + PKCE + redirects) lives in the
// browser-only entry: `@maintainerd/maintainerd-sdk-javascript/browser`.

export * from './credentials.js'
export * from './discovery.js'
export * from './verify.js'
export * from './introspect.js'
export * from './apiClient.js'
export * from './profile.js'
export type { ProfileStore, TokenSet, TokenStore } from './storage.js'
export { memoryProfileStore, memoryTokenStore } from './storage.js'
