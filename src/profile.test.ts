import { describe, expect, it } from 'vitest'
import { normalizeAccountProfile, profileDisplayName, profileInitials } from './profile.js'

describe('normalizeAccountProfile', () => {
  it('maps standard OIDC userinfo claims into the SDK profile shape', () => {
    expect(
      normalizeAccountProfile({
        sub: 'user-1',
        name: 'Reyco Seguma',
        email: 'reyco@example.test',
        email_verified: true,
        picture: 'https://identity.example.test/me.png',
        updated_at: 1780000000,
      }),
    ).toEqual({
      subject: 'user-1',
      displayName: 'Reyco Seguma',
      email: 'reyco@example.test',
      emailVerified: true,
      pictureUrl: 'https://identity.example.test/me.png',
      preferredUsername: '',
      updatedAt: 1780000000,
    })
  })

  it('falls back to email for display and returns null when no identity claims exist', () => {
    expect(normalizeAccountProfile({ email: 'admin@example.test' })?.displayName).toBe(
      'admin@example.test',
    )
    expect(normalizeAccountProfile({ aud: 'core' })).toBeNull()
  })
})

describe('profile display helpers', () => {
  it('derive a stable label and initials for menus', () => {
    const profile = normalizeAccountProfile({ sub: 'u1', name: 'Reyco Seguma' })

    expect(profileDisplayName(profile)).toBe('Reyco Seguma')
    expect(profileInitials(profile)).toBe('RS')
    expect(profileInitials(null)).toBe('US')
  })
})
