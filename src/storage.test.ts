import { describe, it, expect, beforeEach } from 'vitest'
import { memoryTokenStore, sessionTokenStore, type TokenSet } from './storage.js'

const sample: TokenSet = { access_token: 'a', token_type: 'Bearer', expires_at: 123 }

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
