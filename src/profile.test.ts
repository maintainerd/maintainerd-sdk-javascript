import { describe, expect, it } from 'vitest'
import { normalizeAccountProfile, profileDisplayName, profileInitials } from './profile.js'

describe('normalizeAccountProfile', () => {
  it('maps standard OIDC userinfo claims into the SDK profile shape', () => {
    expect(
      normalizeAccountProfile({
        sub: 'user-1',
        name: 'Reyco Seguma',
        given_name: 'Reyco',
        family_name: 'Seguma',
        preferred_username: 'reyco',
        email: 'reyco@example.test',
        email_verified: true,
        picture: 'https://identity.example.test/me.png',
        updated_at: 1780000000,
      }),
    ).toEqual({
      subject: 'user-1',
      displayName: 'Reyco Seguma',
      givenName: 'Reyco',
      familyName: 'Seguma',
      email: 'reyco@example.test',
      emailVerified: true,
      pictureUrl: 'https://identity.example.test/me.png',
      preferredUsername: 'reyco',
      updatedAt: 1780000000,
    })
  })

  it('builds the display name from given_name and family_name when name is absent', () => {
    expect(
      normalizeAccountProfile({ sub: 'u1', given_name: 'Ada', family_name: 'Lovelace' })?.displayName,
    ).toBe('Ada Lovelace')
  })

  it('reads only the OIDC Core 5.1 names, not the retired maintainerd ones', () => {
    const profile = normalizeAccountProfile({
      sub: 'u1',
      first_name: 'Old',
      last_name: 'Name',
      display_name: 'Legacy',
      updated_at: '2026-01-01',
    })
    expect(profile?.givenName).toBe('')
    expect(profile?.familyName).toBe('')
    expect(profile?.displayName).toBe('')
    expect(profile?.updatedAt).toBeNull()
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
