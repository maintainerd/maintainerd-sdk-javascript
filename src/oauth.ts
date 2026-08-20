// OAuthClient — the maintainerd browser login, written once. A public SPA
// (authorization_code + PKCE + refresh_token) against the identity app's OIDC
// endpoints, using the console client that setup registered in auth.

import { discover, type OidcProvider } from './discovery.js'
import { randomString, codeChallengeS256 } from './pkce.js'
import { sessionTokenStore, type TokenSet, type TokenStore } from './storage.js'

export interface OAuthConfig {
  /** The identity app's OIDC issuer (endpoints are discovered from it). */
  issuer: string
  /** The console OAuth client id — `console_oauth_client_id` from core setup. */
  clientId: string
  /** This app's callback URL (must match a registered redirect_uri). */
  redirectUri: string
  /** Scopes to request (defaults to `openid profile email`). */
  scopes?: string[]
  /** The API audience tokens should be minted for (e.g. core's API identifier). */
  audience?: string
  /** Where to send the browser after logout. */
  postLogoutRedirectUri?: string
  /** Token persistence (defaults to sessionStorage). */
  store?: TokenStore
  /** Injectable fetch (tests / non-browser). */
  fetch?: typeof fetch
}

const TX_KEY = 'maintainerd.oauth.tx'

interface Transaction {
  state: string
  verifier: string
  returnTo: string
}

export class OAuthClient {
  private cfg: Required<Pick<OAuthConfig, 'issuer' | 'clientId' | 'redirectUri'>> & OAuthConfig
  private store: TokenStore
  private fetchFn: typeof fetch
  private provider?: OidcProvider

  constructor(config: OAuthConfig) {
    if (!config.issuer || !config.clientId || !config.redirectUri) {
      throw new Error('maintainerd: OAuthClient requires issuer, clientId and redirectUri')
    }
    this.cfg = config
    this.store = config.store ?? sessionTokenStore()
    this.fetchFn = config.fetch ?? fetch
  }

  private async oidc(): Promise<OidcProvider> {
    if (!this.provider) this.provider = await discover(this.cfg.issuer, this.fetchFn)
    return this.provider
  }

  /** Begin login: stash a PKCE transaction and redirect to the authorize endpoint. */
  async login(returnTo: string = window.location.pathname + window.location.search): Promise<void> {
    const p = await this.oidc()
    const verifier = randomString()
    const state = randomString(16)
    const tx: Transaction = { state, verifier, returnTo }
    sessionStorage.setItem(TX_KEY, JSON.stringify(tx))

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.cfg.clientId,
      redirect_uri: this.cfg.redirectUri,
      scope: (this.cfg.scopes ?? ['openid', 'profile', 'email']).join(' '),
      state,
      code_challenge: await codeChallengeS256(verifier),
      code_challenge_method: 'S256',
    })
    if (this.cfg.audience) params.set('audience', this.cfg.audience)
    window.location.assign(`${p.authorization_endpoint}?${params.toString()}`)
  }

  /**
   * Complete login on the callback route. Validates state, exchanges the code
   * (with the PKCE verifier) for tokens, stores them, and returns where to go.
   */
  async handleCallback(currentUrl: string = window.location.href): Promise<{ returnTo: string }> {
    const url = new URL(currentUrl)
    const code = url.searchParams.get('code')
    const state = url.searchParams.get('state')
    const err = url.searchParams.get('error')
    if (err) throw new Error(`maintainerd: authorization error: ${err}`)
    if (!code || !state) throw new Error('maintainerd: missing code/state on callback')

    const raw = sessionStorage.getItem(TX_KEY)
    if (!raw) throw new Error('maintainerd: no pending login transaction')
    const tx = JSON.parse(raw) as Transaction
    sessionStorage.removeItem(TX_KEY)
    if (tx.state !== state) throw new Error('maintainerd: state mismatch (possible CSRF)')

    const p = await this.oidc()
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.cfg.redirectUri,
      client_id: this.cfg.clientId,
      code_verifier: tx.verifier,
    })
    this.store.set(await this.exchange(p.token_endpoint, body))
    return { returnTo: tx.returnTo || '/' }
  }

  /** A valid access token, refreshing transparently when it's about to expire. */
  async getAccessToken(): Promise<string | null> {
    let tokens = this.store.get()
    if (!tokens) return null
    if (Date.now() < tokens.expires_at - 30_000) return tokens.access_token
    if (!tokens.refresh_token) return null
    tokens = await this.refresh(tokens.refresh_token)
    return tokens?.access_token ?? null
  }

  isAuthenticated(): boolean {
    const t = this.store.get()
    return !!t && (Date.now() < t.expires_at || !!t.refresh_token)
  }

  /** The id-token claims (unverified — for display; the API verifies the access token). */
  getIdClaims(): Record<string, unknown> | null {
    const t = this.store.get()
    if (!t?.id_token) return null
    try {
      const payload = t.id_token.split('.')[1]
      if (!payload) return null
      return JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>
    } catch {
      return null
    }
  }

  /** Clear the session and redirect to the identity end-session endpoint. */
  async logout(): Promise<void> {
    const t = this.store.get()
    this.store.set(null)
    const p = await this.oidc()
    if (p.end_session_endpoint) {
      const params = new URLSearchParams({ client_id: this.cfg.clientId })
      if (this.cfg.postLogoutRedirectUri) params.set('post_logout_redirect_uri', this.cfg.postLogoutRedirectUri)
      if (t?.id_token) params.set('id_token_hint', t.id_token)
      window.location.assign(`${p.end_session_endpoint}?${params.toString()}`)
    } else if (this.cfg.postLogoutRedirectUri) {
      window.location.assign(this.cfg.postLogoutRedirectUri)
    }
  }

  private async refresh(refreshToken: string): Promise<TokenSet | null> {
    const p = await this.oidc()
    const body = new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: this.cfg.clientId,
    })
    try {
      const tokens = await this.exchange(p.token_endpoint, body)
      this.store.set(tokens)
      return tokens
    } catch {
      this.store.set(null) // refresh failed — force re-login
      return null
    }
  }

  private async exchange(tokenEndpoint: string, body: URLSearchParams): Promise<TokenSet> {
    const res = await this.fetchFn(tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: body.toString(),
    })
    const data = (await res.json()) as {
      access_token?: string
      token_type?: string
      expires_in?: number
      refresh_token?: string
      id_token?: string
      scope?: string
      error?: string
      error_description?: string
    }
    if (!res.ok || !data.access_token) {
      throw new Error(`maintainerd: token exchange failed: ${data.error ?? res.status}${data.error_description ? ` (${data.error_description})` : ''}`)
    }
    return {
      access_token: data.access_token,
      token_type: data.token_type ?? 'Bearer',
      expires_at: Date.now() + (data.expires_in ?? 300) * 1000,
      refresh_token: data.refresh_token,
      id_token: data.id_token,
      scope: data.scope,
    }
  }
}
