import { describe, it, expect, vi, beforeEach } from 'vitest'
import { OAuthClient } from './oauth.js'
import { memoryProfileStore, memoryTokenStore } from './storage.js'
import { base64UrlEncode, base64UrlEncodeString } from './base64url.js'

// ---- helpers -------------------------------------------------------------

let sessionMap: Map<string, string>
let assign: ReturnType<typeof vi.fn>

beforeEach(() => {
  sessionMap = new Map()
  ;(globalThis as unknown as { sessionStorage: unknown }).sessionStorage = {
    getItem: (k: string) => sessionMap.get(k) ?? null,
    setItem: (k: string, v: string) => sessionMap.set(k, v),
    removeItem: (k: string) => sessionMap.delete(k),
  }
  assign = vi.fn()
  ;(globalThis as unknown as { window: unknown }).window = { location: { assign, pathname: '/here', search: '?q=1' } }
})

async function idKey() {
  const kp = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair
  const jwk = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as Record<string, unknown>
  jwk.kid = 'id-kid'
  return { key: kp.privateKey, jwks: { keys: [jwk] } }
}
async function signId(key: CryptoKey, payload: Record<string, unknown>) {
  const input = `${base64UrlEncodeString(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'id-kid' }))}.${base64UrlEncodeString(JSON.stringify(payload))}`
  const sig = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, new TextEncoder().encode(input))
  return `${input}.${base64UrlEncode(new Uint8Array(sig))}`
}

const disco = {
  issuer: 'https://iss',
  authorization_endpoint: 'https://iss/authorize',
  token_endpoint: 'https://iss/token',
  jwks_uri: 'https://iss/jwks',
  userinfo_endpoint: 'https://iss/userinfo',
  end_session_endpoint: 'https://iss/logout',
}

// Route a fake fetch by URL.
function router(routes: Record<string, () => Response>): typeof fetch {
  return (async (url: string) => {
    const u = String(url)
    if (u.includes('.well-known')) return new Response(JSON.stringify(disco), { status: 200 })
    for (const key of Object.keys(routes)) if (u.includes(key)) return routes[key]!()
    return new Response('{}', { status: 200 })
  }) as unknown as typeof fetch
}

// ---- tests ---------------------------------------------------------------

describe('OAuthClient.login', () => {
  it('redirects to /authorize with PKCE, state and nonce', async () => {
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', fetch: router({}) })
    await client.login()
    const target = new URL(assign.mock.calls[0]?.[0] as string)
    expect(target.origin + target.pathname).toBe('https://iss/authorize')
    expect(target.searchParams.get('code_challenge_method')).toBe('S256')
    expect(target.searchParams.get('code_challenge')).toBeTruthy()
    expect(target.searchParams.get('state')).toBeTruthy()
    expect(target.searchParams.get('nonce')).toBeTruthy()
    // transaction stashed, returnTo defaulted from window.location
    const tx = JSON.parse(sessionMap.get('maintainerd.oauth.tx') as string)
    expect(tx.returnTo).toBe('/here?q=1')
  })
})

describe('OAuthClient bearer mode', () => {
  it('verifies the id_token (signature + nonce) and stores tokens', async () => {
    const { key, jwks } = await idKey()
    const now = Math.floor(Date.now() / 1000)
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/x' }))
    const idToken = await signId(key, {
      token_type: 'id_token',
      iss: 'https://iss',
      aud: 'c',
      exp: now + 60,
      nonce: 'N',
      sub: 'u1',
      name: 'Admin User',
      email: 'admin@example.test',
    })
    const fetch = router({
      '/token': () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 3600, id_token: idToken, refresh_token: 'RT' }), { status: 200 }),
      '/jwks': () => new Response(JSON.stringify(jwks), { status: 200 }),
    })
    const store = memoryTokenStore()
    const profileStore = memoryProfileStore()
    const client = new OAuthClient({
      issuer: 'https://iss',
      clientId: 'c',
      redirectUri: 'https://app/cb',
      store,
      profileStore,
      fetch,
    })
    const r = await client.handleCallback('https://app/cb?code=abc&state=S')
    expect(r.returnTo).toBe('/x')
    expect(store.get()?.access_token).toBe('AT')
    expect(profileStore.get()?.displayName).toBe('Admin User')
    expect(client.getProfile()?.email).toBe('admin@example.test')
    expect(client.isAuthenticated()).toBe(true)
    expect(await client.getAccessToken()).toBe('AT')
  })

  it('rejects an id_token whose nonce does not match', async () => {
    const { key, jwks } = await idKey()
    const now = Math.floor(Date.now() / 1000)
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'GOOD', verifier: 'V', returnTo: '/' }))
    const idToken = await signId(key, { token_type: 'id_token', iss: 'https://iss', aud: 'c', exp: now + 60, nonce: 'EVIL' })
    const fetch = router({
      '/token': () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 60, id_token: idToken }), { status: 200 }),
      '/jwks': () => new Response(JSON.stringify(jwks), { status: 200 }),
    })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', fetch })
    await expect(client.handleCallback('https://app/cb?code=abc&state=S')).rejects.toThrow(/nonce/)
  })

  it('refreshes an expired access token', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    let call = 0
    const fetch = router({
      '/token': () => {
        call++
        return new Response(
          JSON.stringify({ access_token: call === 1 ? 'OLD' : 'NEW', expires_in: call === 1 ? -1 : 3600, refresh_token: 'RT' }),
          { status: 200 },
        )
      },
    })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S') // stores OLD, already expired
    expect(await client.getAccessToken()).toBe('NEW') // triggered a refresh
  })

  it('userInfo attaches the bearer token, stores profile; logout clears + redirects', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const fetch = router({
      '/token': () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 3600 }), { status: 200 }),
      '/userinfo': () => new Response(JSON.stringify({ sub: 'u1', email: 'a@b.c' }), { status: 200 }),
    })
    const profileStore = memoryProfileStore()
    const client = new OAuthClient({
      issuer: 'https://iss',
      clientId: 'c',
      redirectUri: 'https://app/cb',
      verifyIdToken: false,
      postLogoutRedirectUri: 'https://app/bye',
      profileStore,
      fetch,
    })
    await client.handleCallback('https://app/cb?code=abc&state=S')
    const me = await client.userInfo()
    expect(me?.sub).toBe('u1')
    expect(profileStore.get()?.email).toBe('a@b.c')
    await client.logout()
    expect(client.isAuthenticated()).toBe(false)
    expect(client.getProfile()).toBeNull()
    expect(String(assign.mock.calls.at(-1)?.[0])).toContain('https://iss/logout')
  })
})

describe('OAuthClient profile', () => {
  it('profile() normalizes userinfo, is null when signed out, and clearProfile() drops it', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const fetch = router({
      '/token': () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 3600 }), { status: 200 }),
      '/userinfo': () => new Response(JSON.stringify({ sub: 'u1', name: 'Ada Admin', email: 'a@b.c' }), { status: 200 }),
    })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, profileStore: memoryProfileStore(), fetch })
    expect(await client.profile()).toBeNull() // no session yet
    await client.handleCallback('https://app/cb?code=abc&state=S')
    expect((await client.profile())?.displayName).toBe('Ada Admin')
    expect(client.getProfile()?.subject).toBe('u1')
    client.clearProfile()
    expect(client.getProfile()).toBeNull()
  })

  it('stores no profile from an id_token whose payload is not JSON', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const fetch = router({
      '/token': () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 3600, id_token: 'h.bm90LWpzb24.s' }), { status: 200 }),
    })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, profileStore: memoryProfileStore(), fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S')
    expect(client.getProfile()).toBeNull()
  })
})

describe('OAuthClient refresh + logout edges', () => {
  // ECO-035: a refreshed ID token is verified before it replaces the stored one.
  it('keeps the stored id_token and profile when a refreshed one fails verification', async () => {
    const { key, jwks } = await idKey()
    const now = Math.floor(Date.now() / 1000)
    const id = (extra: Record<string, unknown>) =>
      signId(key, { token_type: 'id_token', iss: 'https://iss', aud: 'c', exp: now + 60, sub: 'u1', name: 'Original', ...extra })
    const original = await id({ nonce: 'N' })
    const otherSub = await id({ sub: 'u2', name: 'Other' })
    const [h, , sig] = (await id({})).split('.')
    const tampered = `${h}.${base64UrlEncodeString(JSON.stringify({ iss: 'https://iss', aud: 'c', sub: 'u1', name: 'Forged' }))}.${sig}`
    const valid = await id({ name: 'Renamed' })
    const refreshed = [otherSub, tampered, valid]
    let call = 0
    const fetch = router({
      '/token': () => {
        call++
        const idToken = call === 1 ? original : refreshed[call - 2]
        return new Response(JSON.stringify({ access_token: `AT${call}`, expires_in: -1, refresh_token: 'RT', id_token: idToken }), { status: 200 })
      },
      '/jwks': () => new Response(JSON.stringify(jwks), { status: 200 }),
    })
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const store = memoryTokenStore()
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', store, profileStore: memoryProfileStore(), fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S')

    for (const bad of ['other sub', 'tampered']) {
      expect(await client.getAccessToken(), bad).toMatch(/^AT/)
      expect(store.get()?.id_token, bad).toBe(original)
      expect(client.getProfile()?.displayName, bad).toBe('Original')
    }
    await client.getAccessToken()
    expect(store.get()?.id_token).toBe(valid)
    expect(client.getProfile()?.displayName).toBe('Renamed')
  })

  it('clears the session when a refresh fails', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    let call = 0
    const fetch = router({
      '/token': () => {
        call++
        return call === 1
          ? new Response(JSON.stringify({ access_token: 'OLD', expires_in: -1, refresh_token: 'RT' }), { status: 200 })
          : new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 }) // refresh rejected
      },
    })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S')
    expect(await client.getAccessToken()).toBeNull()
    expect(client.isAuthenticated()).toBe(false)
  })

  it('shares one refresh between parallel callers (ECO-013)', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    let refreshes = 0
    const fetch = router({
      '/token': () => {
        if (refreshes++ === 0) return new Response(JSON.stringify({ access_token: 'OLD', expires_in: -1, refresh_token: 'RT' }), { status: 200 })
        // auth rotates on first use and refuses the same refresh token again
        return refreshes === 2
          ? new Response(JSON.stringify({ access_token: 'NEW', expires_in: 3600, refresh_token: 'RT2' }), { status: 200 })
          : new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 })
      },
    })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S')
    const got = await Promise.all(Array.from({ length: 5 }, () => client.getAccessToken()))
    expect(got).toEqual(['NEW', 'NEW', 'NEW', 'NEW', 'NEW'])
    expect(refreshes - 1).toBe(1) // one /token refresh request
    expect(client.isAuthenticated()).toBe(true)
  })

  it('keeps the session when the refresh hits a network error (ECO-013)', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    let call = 0
    const fetch = router({
      '/token': () => {
        if (call++ === 0) return new Response(JSON.stringify({ access_token: 'OLD', expires_in: -1, refresh_token: 'RT' }), { status: 200 })
        throw new TypeError('Failed to fetch')
      },
    })
    const store = memoryTokenStore()
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, store, fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S')
    await expect(client.getAccessToken()).rejects.toThrow(/Failed to fetch/)
    expect(store.get()?.refresh_token).toBe('RT')
  })

  it('logout falls back to postLogoutRedirectUri when there is no end-session endpoint', async () => {
    const noLogout = { ...disco }
    delete (noLogout as { end_session_endpoint?: string }).end_session_endpoint
    const fetch = (async (url: string) => new Response(JSON.stringify(noLogout), { status: 200 })) as unknown as typeof fetch
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', postLogoutRedirectUri: 'https://app/bye', fetch })
    await client.logout()
    expect(String(assign.mock.calls.at(-1)?.[0])).toBe('https://app/bye')
  })
})

describe('OAuthClient cookie mode', () => {
  it('sends X-Token-Delivery: cookie + credentials:include and holds no token', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/home' }))
    const seen: RequestInit[] = []
    const fetch = (async (url: string, init: RequestInit = {}) => {
      if (String(url).includes('.well-known')) return new Response(JSON.stringify(disco), { status: 200 })
      seen.push(init)
      if (String(url).includes('/userinfo')) return new Response(JSON.stringify({ sub: 'u1' }), { status: 200 })
      return new Response('{}', { status: 200 })
    }) as unknown as typeof fetch
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', tokenDelivery: 'cookie', fetch })
    const r = await client.handleCallback('https://app/cb?code=abc&state=S')
    expect(r.returnTo).toBe('/home')
    expect(seen[0]?.credentials).toBe('include')
    expect((seen[0]?.headers as Record<string, string>)['X-Token-Delivery']).toBe('cookie')
    expect(await client.getAccessToken()).toBeNull()
    expect(client.isAuthenticated()).toBe(false)
    const me = await client.userInfo() // uses credentials:include
    expect(me?.sub).toBe('u1')
  })
})

describe('OAuthClient defaults and preconditions', () => {
  it('keeps tokens in memory by default, not sessionStorage (ECO-030)', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'S', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const fetch = router({ '/token': () => new Response(JSON.stringify({ access_token: 'AT', expires_in: 3600, refresh_token: 'RT' }), { status: 200 }) })
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', verifyIdToken: false, fetch })
    await client.handleCallback('https://app/cb?code=abc&state=S')
    expect(await client.getAccessToken()).toBe('AT')
    expect(sessionMap.has('maintainerd.tokens')).toBe(false)
  })

  it('refuses cookie mode when the app is not on the issuer origin (ECO-014)', () => {
    ;(window.location as unknown as { origin: string }).origin = 'https://app.other.example'
    expect(() => new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', tokenDelivery: 'cookie' })).toThrow(/issuer's origin/)
    ;(window.location as unknown as { origin: string }).origin = 'https://iss'
    expect(() => new OAuthClient({ issuer: 'https://iss/', clientId: 'c', redirectUri: 'https://iss/cb', tokenDelivery: 'cookie' })).not.toThrow()
  })
})

describe('OAuthClient errors', () => {
  it('requires issuer/clientId/redirectUri', () => {
    expect(() => new OAuthClient({ issuer: '', clientId: 'c', redirectUri: 'r' })).toThrow()
  })
  it('rejects a state mismatch (CSRF) before contacting the server', async () => {
    sessionMap.set('maintainerd.oauth.tx', JSON.stringify({ state: 'GOOD', nonce: 'N', verifier: 'V', returnTo: '/' }))
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', fetch: router({}) })
    await expect(client.handleCallback('https://app/cb?code=abc&state=EVIL')).rejects.toThrow(/state/)
  })
  it('surfaces an authorization error and a missing transaction', async () => {
    const client = new OAuthClient({ issuer: 'https://iss', clientId: 'c', redirectUri: 'https://app/cb', fetch: router({}) })
    await expect(client.handleCallback('https://app/cb?error=access_denied')).rejects.toThrow(/access_denied/)
    await expect(client.handleCallback('https://app/cb?code=abc&state=S')).rejects.toThrow(/transaction/)
  })
})
