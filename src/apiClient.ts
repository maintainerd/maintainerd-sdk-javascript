// A thin fetch wrapper that attaches a bearer token to every call and surfaces
// 401s. Isomorphic: the token comes from a generic `getToken` provider, so it
// works with the browser OAuthClient (getAccessToken) OR a Node backend's M2M
// Credentials (token). No auth logic is re-implemented per app.

export interface ApiClientConfig {
  /** API origin, e.g. https://console.maintainerd.local/api/v1 */
  baseUrl: string
  /**
   * Supplies the access token for BEARER mode (browser: OAuthClient.getAccessToken;
   * Node: Credentials.token). Omit in COOKIE mode.
   */
  getToken?: () => Promise<string | null>
  /**
   * COOKIE mode: send httpOnly auth cookies with every request (`credentials:
   * 'include'`) instead of an Authorization header. Use with tokenDelivery:'cookie'.
   */
  withCredentials?: boolean
  fetch?: typeof fetch
  /** Called when the API returns 401. */
  onUnauthorized?: () => void
}

export class ApiClient {
  constructor(private cfg: ApiClientConfig) {}

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers)
    headers.set('Accept', 'application/json')
    if (this.cfg.getToken) {
      const token = await this.cfg.getToken()
      if (token) headers.set('Authorization', `Bearer ${token}`)
    }

    const base = this.cfg.baseUrl.replace(/\/+$/, '')
    const reqInit: RequestInit = { ...init, headers }
    if (this.cfg.withCredentials) reqInit.credentials = 'include'
    const res = await (this.cfg.fetch ?? fetch)(base + path, reqInit)

    if (res.status === 401) {
      this.cfg.onUnauthorized?.()
      throw new Error('maintainerd: unauthorized')
    }
    const text = await res.text()
    const data = text ? JSON.parse(text) : undefined
    if (!res.ok) {
      const message = (data && (data.error || data.message)) || `request failed (${res.status})`
      throw new Error(`maintainerd: ${message}`)
    }
    return data as T
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>(path)
  }

  post<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  }

  patch<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>(path, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  }

  delete<T>(path: string): Promise<T> {
    return this.request<T>(path, { method: 'DELETE' })
  }
}
