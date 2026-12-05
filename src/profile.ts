/** The signed-in user, read from OIDC Core §5.1 standard claims (ID token or userinfo). */
export interface AccountProfile {
  subject: string
  displayName: string
  givenName: string
  familyName: string
  email: string
  emailVerified: boolean | null
  pictureUrl: string
  preferredUsername: string
  /** Seconds since the epoch. */
  updatedAt: number | null
}

function stringClaim(claims: Record<string, unknown>, key: string): string {
  const value = claims[key]
  return typeof value === 'string' ? value.trim() : ''
}

function booleanClaim(claims: Record<string, unknown>, key: string): boolean | null {
  const value = claims[key]
  return typeof value === 'boolean' ? value : null
}

function numberClaim(claims: Record<string, unknown>, key: string): number | null {
  const value = claims[key]
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

export function normalizeAccountProfile(
  claims: Record<string, unknown> | null | undefined,
): AccountProfile | null {
  if (!claims) return null

  const subject = stringClaim(claims, 'sub')
  const email = stringClaim(claims, 'email')
  const givenName = stringClaim(claims, 'given_name')
  const familyName = stringClaim(claims, 'family_name')
  const preferredUsername = stringClaim(claims, 'preferred_username')
  const displayName =
    stringClaim(claims, 'name') ||
    [givenName, familyName].filter(Boolean).join(' ') ||
    preferredUsername ||
    email

  if (!subject && !displayName && !email) return null

  return {
    subject,
    displayName,
    givenName,
    familyName,
    email,
    emailVerified: booleanClaim(claims, 'email_verified'),
    pictureUrl: stringClaim(claims, 'picture'),
    preferredUsername,
    updatedAt: numberClaim(claims, 'updated_at'),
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
