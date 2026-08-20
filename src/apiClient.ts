// A thin fetch wrapper that attaches the OAuth access token to every call and
// surfaces 401s — so a frontend never re-implements auth-header plumbing.

import type { OAuthClient } from './oauth.js'

export interface ApiClientConfig {
  /** API origin, e.g. https://console.maintainerd.local/api/v1 */
  baseUrl: string
  /** The OAuth client that mints/refreshes access tokens. */
  auth: OAuthClient
  fetch?: typeof fetch
  /** Called when the API returns 401 (e.g. to trigger re-login). */
  onUnauthorized?: () => void
}

export class ApiClient {
  constructor(private cfg: ApiClientConfig) {}

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const token = await this.cfg.auth.getAccessToken()
    const headers = new Headers(init.headers)
    headers.set('Accept', 'application/json')
    if (token) headers.set('Authorization', `Bearer ${token}`)

    const base = this.cfg.baseUrl.replace(/\/+$/, '')
    const res = await (this.cfg.fetch ?? fetch)(base + path, { ...init, headers })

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
