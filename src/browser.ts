// @maintainerd/maintainerd-sdk-javascript/browser — the interactive OAuth2 login flow. BROWSER ONLY:
// it uses window (redirects) and sessionStorage. Import this entry in a frontend;
// import the main entry (`@maintainerd/maintainerd-sdk-javascript`) in Node or in isomorphic code.
//
// Re-exports the isomorphic core too, so a frontend can get login + api client +
// verification from a single import.

export { OAuthClient } from './oauth.js'
export type { OAuthConfig } from './oauth.js'
export { sessionProfileStore, sessionTokenStore } from './storage.js'
export { randomString, codeChallengeS256 } from './pkce.js'
export { normalizeAccountProfile, profileDisplayName, profileInitials } from './profile.js'
export type { AccountProfile } from './profile.js'

export * from './credentials.js'
export * from './discovery.js'
export * from './verify.js'
export * from './introspect.js'
export * from './apiClient.js'
export type { ProfileStore, TokenSet, TokenStore } from './storage.js'
export { memoryProfileStore, memoryTokenStore } from './storage.js'
