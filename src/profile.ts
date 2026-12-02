export interface AccountProfile {
  subject: string
  displayName: string
  email: string
  emailVerified: boolean | null
  pictureUrl: string
  preferredUsername: string
  updatedAt: number | null
}

function stringClaim(claims: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const value = claims[key]
    if (typeof value === 'string' && value.trim() !== '') return value.trim()
  }
  return ''
}

function booleanClaim(claims: Record<string, unknown>, ...keys: string[]): boolean | null {
  for (const key of keys) {
    const value = claims[key]
    if (typeof value === 'boolean') return value
  }
  return null
}

function numberClaim(claims: Record<string, unknown>, ...keys: string[]): number | null {
  for (const key of keys) {
    const value = claims[key]
    if (typeof value === 'number' && Number.isFinite(value)) return value
  }
  return null
}

export function normalizeAccountProfile(
  claims: Record<string, unknown> | null | undefined,
): AccountProfile | null {
  if (!claims) return null

  const subject = stringClaim(claims, 'sub', 'subject', 'user_id', 'user_uuid')
  const email = stringClaim(claims, 'email')
  const displayName =
    stringClaim(claims, 'name', 'display_name', 'displayName', 'preferred_username') || email

  if (!subject && !displayName && !email) return null

  return {
    subject,
    displayName,
    email,
    emailVerified: booleanClaim(claims, 'email_verified', 'emailVerified'),
    pictureUrl: stringClaim(claims, 'picture', 'picture_url', 'avatar_url', 'profile_url'),
    preferredUsername: stringClaim(claims, 'preferred_username', 'username'),
    updatedAt: numberClaim(claims, 'updated_at', 'updatedAt'),
  }
}

export function profileDisplayName(profile: AccountProfile | null | undefined): string {
  return profile?.displayName || profile?.email || profile?.preferredUsername || 'User'
}

export function profileInitials(profile: AccountProfile | null | undefined): string {
  const label = profileDisplayName(profile)
  return label
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() ?? '')
    .join('')
    .padEnd(2, label[1]?.toUpperCase() ?? 'U')
    .slice(0, 2)
}
