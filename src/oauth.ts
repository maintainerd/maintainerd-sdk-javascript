// OAuthClient — the maintainerd browser login, written once and hardened. A
// public SPA (authorization_code + PKCE + refresh) against the identity app's
// OIDC endpoints, using the console client that setup registered in auth.
//
// Supports BOTH token-delivery modes auth offers:
//   - 'bearer' (default): tokens are returned in the response body; the app
//     stores them and attaches `Authorization: Bearer <token>`.
//   - 'cookie': the app sends `X-Token-Delivery: cookie`; auth sets httpOnly,
//     Secure `__Host-*` cookies and the app calls the API with credentials
//     included. Same-origin only (an app served from auth's own host or behind the
//     same proxy): auth's CORS is never credentialed and the cookies are host-only.
//     Auth still returns the tokens in the response body too.
//
// Security: PKCE (S256), `state` (CSRF), and `nonce` + full id_token
// verification (signature via JWKS + iss/aud/exp/nonce) in bearer mode.

import { discover, type OidcProvider } from './discovery.js'
import { randomString, codeChallengeS256 } from './pkce.js'
import { requestToken, TokenEndpointError } from './http.js'
import { base64UrlDecodeToString } from './base64url.js'
import { TokenVerifier } from './verify.js'
import {
  memoryTokenStore,
  sessionProfileStore,
  type ProfileStore,
  type TokenSet,
  type TokenStore,
} from './storage.js'
import { normalizeAccountProfile, type AccountProfile } from './profile.js'

export type TokenDelivery = 'bearer' | 'cookie'

export interface OAuthConfig {
  /** The identity app's OIDC issuer (endpoints are discovered from it). */
  issuer: string
  /** The console OAuth client id — `console_oauth_client_id` from core setup. */
  clientId: string
  /** This app's callback URL (must match a registered redirect_uri). */
  redirectUri: string
  /** Scopes to request (defaults to `openid profile email offline_access`). */
  scopes?: string[]
  /** The API audience tokens should be minted for (e.g. core's API identifier). */
  audience?: string
  /** Where to send the browser after logout. */
  postLogoutRedirectUri?: string
  /**
   * How auth delivers tokens: 'bearer' (default, token in body) or 'cookie'
   * (httpOnly `__Host-*` cookies). Cookie mode needs the app on the issuer's origin.
   */
  tokenDelivery?: TokenDelivery
  /** Verify the id_token signature + claims in bearer mode (default true). */
  verifyIdToken?: boolean
  /** Token persistence for bearer mode. Defaults to memory, so an XSS cannot read a
   *  stored refresh token; `sessionTokenStore()` survives reloads at that risk. */
  store?: TokenStore
  /** Account display metadata persistence (defaults to sessionStorage). */
  profileStore?: ProfileStore
  /** Injectable fetch (tests / non-browser). */
  fetch?: typeof fetch
}

const TX_KEY = 'maintainerd.oauth.tx'

interface Transaction {
  state: string
  nonce: string
  verifier: string
  returnTo: string
}

export class OAuthClient {
  private cfg: OAuthConfig
  private delivery: TokenDelivery
  private store: TokenStore
  private profileStore: ProfileStore
  private fetchFn: typeof fetch
  private provider?: OidcProvider
  private verifier?: TokenVerifier
  private refreshing: Promise<TokenSet | null> | null = null

  constructor(config: OAuthConfig) {
    if (!config.issuer || !config.clientId || !config.redirectUri) {
      throw new Error('maintainerd: OAuthClient requires issuer, clientId and redirectUri')
    }
    this.cfg = config
    this.delivery = config.tokenDelivery ?? 'bearer'
    const appOrigin = typeof window === 'undefined' ? undefined : window.location?.origin
    const issuerOrigin = new URL(config.issuer).origin
    if (this.delivery === 'cookie' && appOrigin && issuerOrigin !== appOrigin) {
      throw new Error(
        `maintainerd: tokenDelivery 'cookie' needs the app on the issuer's origin (${issuerOrigin}), not ${appOrigin}: ` +
          "auth's cookies are host-only and its CORS is never credentialed. Use 'bearer' or a backend-for-frontend.",
      )
    }
    this.store = config.store ?? memoryTokenStore()
    this.profileStore = config.profileStore ?? sessionProfileStore()
    this.fetchFn = config.fetch ?? fetch
  }

  private async oidc(): Promise<OidcProvider> {
    if (!this.provider) this.provider = await discover(this.cfg.issuer, this.fetchFn)
    return this.provider
  }

  /** Begin login: stash a PKCE/nonce transaction and redirect to /authorize. */
  async login(returnTo: string = window.location.pathname + window.location.search): Promise<void> {
    const p = await this.oidc()
    const verifier = randomString()
    const state = randomString(16)
    const nonce = randomString(16)
    const tx: Transaction = { state, nonce, verifier, returnTo }
    sessionStorage.setItem(TX_KEY, JSON.stringify(tx))

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.cfg.clientId,
      redirect_uri: this.cfg.redirectUri,
      scope: (this.cfg.scopes ?? ['openid', 'profile', 'email', 'offline_access']).join(' '),
      state,
      nonce,
      code_challenge: await codeChallengeS256(verifier),
      code_challenge_method: 'S256',
    })
    if (this.cfg.audience) params.set('audience', this.cfg.audience)
    window.location.assign(`${p.authorization_endpoint}?${params.toString()}`)
  }

  /**
   * Complete login on the callback route: validate state, exchange the code
   * (with the PKCE verifier), and — in bearer mode — verify the id_token
   * (signature + iss/aud/exp + nonce) before storing tokens. In cookie mode auth
   * set the httpOnly cookies and verified server-side; nothing is stored here.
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
    if (!timingSafeEqual(tx.state, state)) throw new Error('maintainerd: state mismatch (possible CSRF)')

    const p = await this.oidc()
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: this.cfg.redirectUri,
      client_id: this.cfg.clientId,
      code_verifier: tx.verifier,
    })

    if (this.delivery === 'cookie') {
      // Auth sets httpOnly __Host-* cookies; we never see the tokens.
      const res = await this.fetchFn(p.token_endpoint, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'X-Token-Delivery': 'cookie',
        },
        body: body.toString(),
      })
      if (!res.ok) throw new Error(`maintainerd: token exchange failed (${res.status})`)
      return { returnTo: tx.returnTo || '/' }
    }

    const raw2 = await requestToken(p.token_endpoint, body, this.fetchFn)
    const tokens: TokenSet = {
      access_token: raw2.access_token,
      token_type: raw2.token_type ?? 'Bearer',
      expires_at: Date.now() + (raw2.expires_in ?? 300) * 1000,
      refresh_token: raw2.refresh_token,
      id_token: raw2.id_token,
      scope: raw2.scope,
    }
    if ((this.cfg.verifyIdToken ?? true) && tokens.id_token) {
      await this.verifyIdToken(tokens.id_token, tx.nonce)
    }
    this.storeProfileFromIdToken(tokens.id_token)
    this.store.set(tokens)
    return { returnTo: tx.returnTo || '/' }
  }

  /** A valid access token (bearer mode), refreshing transparently. In cookie
   *  mode returns null — the browser sends the httpOnly cookie automatically. */
  async getAccessToken(): Promise<string | null> {
    if (this.delivery === 'cookie') return null
    let tokens = this.store.get()
    if (!tokens) return null
    if (Date.now() < tokens.expires_at - 30_000) return tokens.access_token
    if (!tokens.refresh_token) return null
    // Single-flight: auth rotates refresh tokens and refuses a reused one, so parallel
    // callers must share one refresh (ECO-013).
    this.refreshing ??= this.refresh(tokens.refresh_token).finally(() => {
      this.refreshing = null
    })
    tokens = await this.refreshing
    return tokens?.access_token ?? null
  }

  /** True when a usable session exists (bearer mode; cookie mode can't read the
   *  httpOnly cookie — use `userInfo()` to confirm the server session). */
  isAuthenticated(): boolean {
    if (this.delivery === 'cookie') return false
    const t = this.store.get()
    return !!t && (Date.now() < t.expires_at || !!t.refresh_token)
  }

  getProfile(): AccountProfile | null {
    return this.profileStore.get()
  }

  clearProfile(): void {
    this.profileStore.set(null)
  }

  async profile(): Promise<AccountProfile | null> {
    const raw = await this.userInfo()
    if (!raw) return null
    return normalizeAccountProfile(raw)
  }

  /** OIDC userinfo — works in both modes (Bearer header, or cookie credentials).
   *  Returns null on 401, i.e. not signed in. */
  async userInfo(): Promise<Record<string, unknown> | null> {
    const p = await this.oidc()
    if (!p.userinfo_endpoint) return null
    const headers: Record<string, string> = { Accept: 'application/json' }
    const init: RequestInit = { headers }
    if (this.delivery === 'cookie') {
      init.credentials = 'include'
    } else {
      const token = await this.getAccessToken()
      if (!token) return null
      headers.Authorization = `Bearer ${token}`
    }
    const res = await this.fetchFn(p.userinfo_endpoint, init)
    if (res.status === 401) return null
    if (!res.ok) throw new Error(`maintainerd: userinfo failed (${res.status})`)
    const raw = (await res.json()) as Record<string, unknown>
    this.profileStore.set(normalizeAccountProfile(raw))
    return raw
  }

  /** Clear the session and redirect to the identity end-session endpoint. */
  async logout(): Promise<void> {
    const t = this.delivery === 'cookie' ? null : this.store.get()
    this.store.set(null)
    this.profileStore.set(null)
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
      const raw = await requestToken(p.token_endpoint, body, this.fetchFn)
      const tokens: TokenSet = {
        access_token: raw.access_token,
        token_type: raw.token_type ?? 'Bearer',
        expires_at: Date.now() + (raw.expires_in ?? 300) * 1000,
        // A rotated refresh token replaces the old one; keep the old if none returned.
        refresh_token: raw.refresh_token ?? refreshToken,
        id_token: raw.id_token,
        scope: raw.scope,
      }
      // OIDC Core §12.2: a refreshed ID token must verify and keep the same sub. One
      // that does not is dropped; the stored ID token and profile stay as they were.
      const prevIdToken = this.store.get()?.id_token
      if (tokens.id_token && (this.cfg.verifyIdToken ?? true) && !(await this.refreshedIdTokenOk(tokens.id_token, prevIdToken))) {
        tokens.id_token = undefined
      }
      if (tokens.id_token) this.storeProfileFromIdToken(tokens.id_token)
      else tokens.id_token = prevIdToken
      this.store.set(tokens)
      return tokens
    } catch (err) {
      // Another caller already rotated it: use the new tokens.
      const current = this.store.get()
      if (current?.refresh_token && current.refresh_token !== refreshToken) return current
      // A network or server error says nothing about the session: keep it, rethrow.
      if (!(err instanceof TokenEndpointError) || err.status >= 500) throw err
      this.store.set(null) // auth refused the refresh token — force re-login
      this.profileStore.set(null)
      return null
    }
  }

  private async idTokenVerifier(): Promise<TokenVerifier> {
    const p = await this.oidc()
    if (!this.verifier) {
      this.verifier = new TokenVerifier({
        jwksUri: p.jwks_uri,
        issuer: p.issuer,
        audience: this.cfg.clientId, // the id_token audience is the client
        fetch: this.fetchFn,
      })
    }
    return this.verifier
  }

  private async verifyIdToken(idToken: string, nonce: string): Promise<void> {
    const verified = await (await this.idTokenVerifier()).verifyIdToken(idToken)
    const claimNonce = verified.claims.nonce
    if (claimNonce !== nonce) throw new Error('maintainerd: id_token nonce mismatch (possible replay)')
  }

  /** No nonce check on refresh (OIDC Core §12.2), but sub must not change. */
  private async refreshedIdTokenOk(idToken: string, prevIdToken: string | undefined): Promise<boolean> {
    try {
      const verified = await (await this.idTokenVerifier()).verifyIdToken(idToken)
      const prevSub = prevIdToken ? decodeJwtPayload(prevIdToken)?.sub : undefined
      return prevSub === undefined || verified.subject === prevSub
    } catch {
      return false
    }
  }

  private storeProfileFromIdToken(idToken: string | undefined): void {
    if (!idToken) return
    const profile = normalizeAccountProfile(decodeJwtPayload(idToken))
    if (profile) this.profileStore.set(profile)
  }
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const payload = token.split('.')[1]
    if (!payload) return null
    return JSON.parse(base64UrlDecodeToString(payload)) as Record<string, unknown>
  } catch {
    return null
  }
}

/** Constant-time-ish string compare for the CSRF `state` (avoids early-exit
 *  timing leaks; both operands are our own random values so length is safe). */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}
