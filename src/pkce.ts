// PKCE (RFC 7636) helpers — Web Crypto, isomorphic (browser + Node >= 18).

import { base64UrlEncode } from './base64url.js'

/** A cryptographically-random URL-safe string (code verifier / state / nonce). */
export function randomString(byteLength = 48): string {
  const bytes = new Uint8Array(byteLength)
  crypto.getRandomValues(bytes)
  return base64UrlEncode(bytes)
}

/** The S256 code challenge for a verifier. */
export async function codeChallengeS256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))
  return base64UrlEncode(new Uint8Array(digest))
}
