// OAuth2 token-endpoint request (isomorphic — uses global fetch). Internal.

export interface RawTokenResponse {
  access_token?: string
  token_type?: string
  expires_in?: number
  refresh_token?: string
  id_token?: string
  scope?: string
  error?: string
  error_description?: string
}

/** The token endpoint answered with an error (as opposed to a network failure). */
export class TokenEndpointError extends Error {
  constructor(message: string, readonly status: number, readonly error?: string) {
    super(message)
  }
}

export async function requestToken(
  tokenEndpoint: string,
  form: URLSearchParams,
  fetchFn: typeof fetch = fetch,
): Promise<RawTokenResponse & { access_token: string }> {
  const res = await fetchFn(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
    body: form.toString(),
  })
  const data = (await res.json().catch(() => ({}))) as RawTokenResponse
  if (!res.ok || !data.access_token) {
    const detail = data.error_description ? ` (${data.error_description})` : ''
    throw new TokenEndpointError(`maintainerd: token endpoint error: ${data.error ?? res.status}${detail}`, res.status, data.error)
  }
  return data as RawTokenResponse & { access_token: string }
}
