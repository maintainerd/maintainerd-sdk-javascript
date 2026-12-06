import { describe, it, expect, beforeEach } from 'vitest'
import {
  memoryProfileStore,
  memoryTokenStore,
  sessionProfileStore,
  sessionTokenStore,
  type TokenSet,
} from './storage.js'

const sample: TokenSet = { access_token: 'a', token_type: 'Bearer', expires_at: 123 }
const profile = {
  subject: 'u1',
  displayName: 'Reyco Seguma',
  givenName: 'Reyco',
  familyName: 'Seguma',
  email: 'reyco@example.test',
  emailVerified: true,
  pictureUrl: '',
  preferredUsername: '',
  updatedAt: null,
}

describe('memoryTokenStore', () => {
  it('stores, returns, and clears', () => {
    const s = memoryTokenStore()
    expect(s.get()).toBeNull()
    s.set(sample)
    expect(s.get()).toEqual(sample)
    s.set(null)
    expect(s.get()).toBeNull()
  })
})

describe('sessionTokenStore', () => {
  beforeEach(() => {
    const m = new Map<string, string>()
    ;(globalThis as unknown as { sessionStorage: unknown }).sessionStorage = {
      getItem: (k: string) => m.get(k) ?? null,
      setItem: (k: string, v: string) => m.set(k, v),
      removeItem: (k: string) => m.delete(k),
    }
  })

  it('persists and clears via sessionStorage', () => {
    const s = sessionTokenStore('k')
    expect(s.get()).toBeNull()
    s.set(sample)
    expect(s.get()).toEqual(sample)
    s.set(null)
    expect(s.get()).toBeNull()
  })

  it('returns null on malformed JSON', () => {
    const s = sessionTokenStore('bad')
    ;(globalThis as unknown as { sessionStorage: { setItem: (k: string, v: string) => void } }).sessionStorage.setItem('bad', '{not json')
    expect(s.get()).toBeNull()
  })
})

describe('profile stores', () => {
  beforeEach(() => {
    const m = new Map<string, string>()
    ;(globalThis as unknown as { sessionStorage: unknown }).sessionStorage = {
      getItem: (k: string) => m.get(k) ?? null,
      setItem: (k: string, v: string) => m.set(k, v),
      removeItem: (k: string) => m.delete(k),
    }
  })

  it('store and clear non-secret account metadata', () => {
    const session = sessionProfileStore('profile')
    const memory = memoryProfileStore()

    session.set(profile)
    memory.set(profile)

    expect(session.get()).toEqual(profile)
    expect(memory.get()).toEqual(profile)

    session.set(null)
    memory.set(null)

    expect(session.get()).toBeNull()
    expect(memory.get()).toBeNull()
  })

  it('reads a malformed stored profile as none', () => {
    sessionStorage.setItem('profile', '{not json')
    expect(sessionProfileStore('profile').get()).toBeNull()
  })
})
