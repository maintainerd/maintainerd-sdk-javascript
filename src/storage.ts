import type { AccountProfile } from './profile.js'

// Token storage abstraction. Default is sessionStorage (a public SPA holds no
// long-lived credential across tabs); swap in a cookie/httpOnly-backed store
// when the app is served same-origin with auth and prefers cookie delivery.

export interface TokenSet {
  access_token: string
  token_type: string
  /** Epoch milliseconds when the access token expires. */
  expires_at: number
  refresh_token?: string
  id_token?: string
  scope?: string
}

export interface TokenStore {
  get(): TokenSet | null
  set(tokens: TokenSet | null): void
}

export interface ProfileStore {
  get(): AccountProfile | null
  set(profile: AccountProfile | null): void
}

/** Persists tokens in sessionStorage (cleared when the tab closes). */
export function sessionTokenStore(key = 'maintainerd.tokens'): TokenStore {
  return {
    get() {
      try {
        const raw = sessionStorage.getItem(key)
        return raw ? (JSON.parse(raw) as TokenSet) : null
      } catch {
        return null
      }
    },
    set(tokens) {
      if (tokens) sessionStorage.setItem(key, JSON.stringify(tokens))
      else sessionStorage.removeItem(key)
    },
  }
}

/** Persists non-secret account display metadata in sessionStorage. */
export function sessionProfileStore(key = 'maintainerd.profile'): ProfileStore {
  return {
    get() {
      try {
        const raw = sessionStorage.getItem(key)
        return raw ? (JSON.parse(raw) as AccountProfile) : null
      } catch {
        return null
      }
    },
    set(profile) {
      if (profile) sessionStorage.setItem(key, JSON.stringify(profile))
      else sessionStorage.removeItem(key)
    },
  }
}

/** In-memory store (lost on reload) — useful for tests or ephemeral sessions. */
export function memoryTokenStore(): TokenStore {
  let value: TokenSet | null = null
  return {
    get: () => value,
    set: (t) => {
      value = t
    },
  }
}

/** In-memory profile store, matching `memoryTokenStore`. */
export function memoryProfileStore(): ProfileStore {
  let value: AccountProfile | null = null
  return {
    get: () => value,
    set: (profile) => {
      value = profile
    },
  }
}
