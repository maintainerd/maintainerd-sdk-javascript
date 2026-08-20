import { describe, it, expect } from 'vitest'
import { randomString, codeChallengeS256 } from './pkce.js'

describe('pkce', () => {
  it('codeChallengeS256 matches the RFC 7636 Appendix B test vector', async () => {
    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
    const challenge = await codeChallengeS256(verifier)
    expect(challenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })

  it('randomString is url-safe and unique', () => {
    const a = randomString()
    const b = randomString()
    expect(a).not.toBe(b)
    expect(a).toMatch(/^[A-Za-z0-9_-]+$/)
    expect(a.length).toBeGreaterThan(40)
  })
})
