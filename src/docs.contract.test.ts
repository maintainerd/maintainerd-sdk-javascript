// The docs' code, run against a real maintainerd-auth (ECO-026 acceptance 2, ECO-027).
// Every fenced block in README.md and docs/*.md preceded by `<!-- snippet: <name> -->`
// runs here as written: only the package import is pointed at src/, and free names a
// reader supplies (the request's token, …) are given. A marked snippet that is not run
// here, or a snippet that no longer works against auth, fails the suite. Skipped like
// src/contract.test.ts unless MAINTAINERD_CONTRACT_ISSUER is set (contract/up.sh).
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterAll, afterEach, describe, expect, it, vi } from 'vitest'
import { discover } from './discovery.js'
import { clientCredentials } from './credentials.js'
import { TokenVerifier } from './verify.js'
import { introspect } from './introspect.js'
import { ath, dpopKey, hostedLogin, issuer, mintDPoP, need, pkjwtKey, stubBrowser } from '../contract/live.js'

const ROOT = resolve(__dirname, '..')
const PKG = '@maintainerd/maintainerd-sdk-javascript'

function markedSnippets(): Map<string, string> {
  const out = new Map<string, string>()
  const files = ['README.md', ...readdirSync(join(ROOT, 'docs')).filter((f) => f.endsWith('.md')).map((f) => `docs/${f}`)]
  for (const f of files) {
    for (const m of readFileSync(join(ROOT, f), 'utf8').matchAll(/<!-- snippet: (\S+) -->\n```ts\n([\s\S]*?)```/g)) {
      if (out.has(m[1]!)) throw new Error(`snippet ${m[1]} is marked twice`)
      out.set(m[1]!, m[2]!)
    }
  }
  return out
}

interface Run {
  /** process.env / import.meta.env values the snippet reads. */
  env?: Record<string, string>
  /** Free names the snippet expects the reader to have in scope. */
  given?: Record<string, unknown>
  /** Names declared by the snippet to hand back for assertions. */
  exports?: string[]
  /** Literal text the snippet hardcodes for its example deployment, and the value to use. */
  replace?: Record<string, string>
}

describe.skipIf(!issuer)('contract: docs snippets against live maintainerd-auth', () => {
  const snippets = markedSnippets()
  const ran = new Set<string>()
  let runs = 0
  const dir = mkdtempSync(join(tmpdir(), 'sdk-snippets-'))
  afterEach(() => {
    vi.unstubAllEnvs()
    vi.unstubAllGlobals()
  })
  afterAll(() => {
    rmSync(dir, { recursive: true, force: true })
    expect([...snippets.keys()].filter((n) => !ran.has(n)), 'marked snippets this suite does not run').toEqual([])
  })

  async function run(name: string, opts: Run = {}): Promise<Record<string, any>> {
    let src = snippets.get(name)
    if (src === undefined) throw new Error(`no snippet marked ${name}`)
    ran.add(name)
    src = src
      .replaceAll(`'${PKG}/browser'`, JSON.stringify(join(ROOT, 'src/browser.ts')))
      .replaceAll(`'${PKG}/grpc'`, JSON.stringify(join(ROOT, 'src/grpc.ts')))
      .replaceAll(`'${PKG}'`, JSON.stringify(join(ROOT, 'src/index.ts')))
    for (const [from, to] of Object.entries(opts.replace ?? {})) {
      if (!src.includes(from)) throw new Error(`snippet ${name} no longer contains ${from}`)
      src = src.replaceAll(from, to)
    }
    const given = Object.keys(opts.given ?? {})
    const prelude = given.length ? `const { ${given.join(', ')} } = (globalThis as any).__snippetGiven\n` : ''
    const exported = `\nexport const __snippetOut = { ${(opts.exports ?? []).join(', ')} }\n`
    // One file per run: a re-import would return the cached module instead of running it again.
    const file = join(dir, `${name.replaceAll('/', '_')}-${++runs}.ts`)
    writeFileSync(file, prelude + src + exported)
    for (const [k, v] of Object.entries(opts.env ?? {})) vi.stubEnv(k, v)
    ;(globalThis as any).__snippetGiven = opts.given
    return (await import(file)).__snippetOut
  }

  const m2mToken = async () => {
    const p = await discover(issuer!)
    return (await clientCredentials({
      tokenEndpoint: p.token_endpoint,
      clientId: need('MAINTAINERD_CONTRACT_CLIENT_ID'),
      clientSecret: need('MAINTAINERD_CONTRACT_CLIENT_SECRET'),
      audience: need('MAINTAINERD_CONTRACT_AUDIENCE'),
    }).token())!
  }
  const verifyFor = async (token: string) => {
    const p = await discover(issuer!)
    return new TokenVerifier({ jwksUri: p.jwks_uri, issuer: p.issuer, audience: need('MAINTAINERD_CONTRACT_AUDIENCE') }).verify(token)
  }
  const m2mEnv = () => ({ ISSUER: issuer!, CLIENT_ID: need('MAINTAINERD_CONTRACT_CLIENT_ID'), CLIENT_SECRET: need('MAINTAINERD_CONTRACT_CLIENT_SECRET') })

  // The guides' audience is the API the seed registers (https://core.maintainerd.local).
  it('the seeded API is the guides\' audience', () => {
    expect(need('MAINTAINERD_CONTRACT_AUDIENCE')).toBe('https://core.maintainerd.local')
  })

  it('pdp-and-control-plane: authorize and a control-plane RPC over mutual TLS', async () => {
    const tenantId = need('MAINTAINERD_CONTRACT_TENANT_ID')
    const forbidden = () => new Error('forbidden')
    const { decision, tenant } = await run('pdp/authorize', {
      env: {
        ISSUER: issuer!,
        CONTROL_CLIENT_ID: need('MAINTAINERD_CONTRACT_CONTROL_CLIENT_ID'),
        CONTROL_PRIVATE_KEY: readFileSync(need('MAINTAINERD_CONTRACT_CONTROL_KEY_FILE'), 'utf8'),
        AUTH_GRPC_ADDR: need('MAINTAINERD_CONTRACT_GRPC_ADDR'),
        AUTH_CA_FILE: need('MAINTAINERD_CONTRACT_GRPC_CA_FILE'),
        CORE_CERT_FILE: need('MAINTAINERD_CONTRACT_GRPC_CERT_FILE'),
        CORE_KEY_FILE: need('MAINTAINERD_CONTRACT_GRPC_KEY_FILE'),
      },
      given: { tenantSlug: need('MAINTAINERD_CONTRACT_TENANT_NAME'), tenantId, forbidden },
      exports: ['decision', 'tenant'],
    })
    expect(decision.allowed).toBe(true)
    expect(tenant.tenantId).toBe(tenantId)
  })

  it('backend-auth: privateKeyJwt', async () => {
    const pkjwt = need('MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID')
    const { token } = await run('backend-auth/private-key-jwt', {
      env: { ISSUER: issuer!, CLIENT_ID: pkjwt, PRIVATE_KEY: pkjwtKey() },
      exports: ['token'],
    })
    expect((await verifyFor(token)).claims.client_id).toBe(pkjwt)
  })

  it('backend-auth: clientCredentials', async () => {
    const { creds } = await run('backend-auth/client-credentials', { env: m2mEnv(), exports: ['creds'] })
    expect((await verifyFor(await creds.token())).claims.client_id).toBe(need('MAINTAINERD_CONTRACT_CLIENT_ID'))
  })

  it('token-verification: TokenVerifier, then authorize on permissions', async () => {
    const token = await m2mToken()
    const tenant = need('MAINTAINERD_CONTRACT_TENANT_ID')
    const { result, verifier } = await run('token-verification/verifier', {
      env: { ISSUER: issuer!, MY_AUD: need('MAINTAINERD_CONTRACT_AUDIENCE'), MY_TENANT_ID: tenant },
      given: { bearerToken: token },
      exports: ['result', 'verifier'],
    })
    expect(result.tenant).toBe(tenant)
    expect(result.subject).toBe(need('MAINTAINERD_CONTRACT_CLIENT_ID'))

    // A DPoP-bound token auth minted, presented with a proof for this request.
    const proof = await dpopKey()
    const bound = await mintDPoP((await discover(issuer!)).token_endpoint, proof)
    const req = { headers: { host: 'api.example', dpop: '' }, method: 'GET', url: '/orders?id=1' }
    req.headers.dpop = await proof('GET', 'https://api.example/orders', { ath: await ath(bound) })
    await run('token-verification/dpop', { given: { verifier, token: bound, req } })
    // The same proof again is a replay, and the bound token without one is refused.
    await expect(run('token-verification/dpop', { given: { verifier, token: bound, req } })).rejects.toThrow(/replayed/)
    await expect(verifier.verify(bound)).rejects.toThrow(/DPoP/)

    // The seeded client holds no permissions (auth lets no one grant a newly created
    // one), so the snippet's permission check must deny, after its tenant check passed.
    const forbidden = () => new Error('forbidden')
    await expect(run('token-verification/authorize', { given: { verifier, token, requestTenantId: tenant, forbidden } })).rejects.toThrow('forbidden')
    await expect(run('token-verification/authorize', { given: { verifier, token, requestTenantId: 'another', forbidden } })).rejects.toThrow('forbidden')
  })

  it('token-verification: introspect, then revoke', async () => {
    const token = await m2mToken()
    const { info } = await run('token-verification/introspect', { env: m2mEnv(), given: { token }, exports: ['info'] })
    expect(info.active).toBe(true)

    // m2m clients get no refresh token; the call is the same for the access token,
    // and the type hint is only a hint (RFC 7009 §2.1).
    const oidc = await discover(issuer!)
    await run('token-verification/revoke', { env: m2mEnv(), given: { refreshToken: token, oidc } })
    const after = await introspect(token, {
      introspectionEndpoint: oidc.introspection_endpoint!,
      clientId: need('MAINTAINERD_CONTRACT_CLIENT_ID'),
      clientSecret: need('MAINTAINERD_CONTRACT_CLIENT_SECRET'),
    })
    expect(after.active).toBe(false)
  })

  it('getting-started: SPA login, callback and the backend check', async () => {
    const clientId = need('MAINTAINERD_CONTRACT_SPA_CLIENT_ID')
    const { location, nav } = stubBrowser(new URL(need('MAINTAINERD_CONTRACT_SPA_REDIRECT_URI')).origin)
    // The snippet derives redirectUri from location.origin + /auth/callback, the seeded redirect URI.
    const { auth } = await run('getting-started/oauth-client', {
      env: { VITE_ISSUER: issuer!, VITE_CLIENT_ID: clientId, VITE_API_AUDIENCE: need('MAINTAINERD_CONTRACT_AUDIENCE') },
      exports: ['auth'],
    })
    await run('getting-started/login', { given: { auth } })
    location.href = await hostedLogin(nav.assigned, clientId)
    await run('getting-started/callback', { given: { auth, location } })
    expect(nav.replaced).toBe('/')

    const token = await auth.getAccessToken()
    expect((await verifyFor(token)).claims.client_id).toBe(clientId)
    // No permissions are seeded (see above), so the guide's check denies.
    await expect(run('getting-started/verify', { env: { ISSUER: issuer!, MY_AUDIENCE: need('MAINTAINERD_CONTRACT_AUDIENCE') }, given: { token } })).rejects.toThrow(
      'forbidden',
    )
  })

  it('README: backend', async () => {
    const pkjwt = need('MAINTAINERD_CONTRACT_PKJWT_CLIENT_ID')
    const bearerToken = await m2mToken()
    const { creds, claims } = await run('readme/backend', {
      replace: { "'https://identity-api.auth.maintainerd.local'": JSON.stringify(issuer) },
      given: {
        MY_CLIENT_ID: pkjwt,
        MY_PRIVATE_KEY: pkjwtKey(),
        CORE_API: 'https://core.maintainerd.local/api/v1',
        MY_AUDIENCE: need('MAINTAINERD_CONTRACT_AUDIENCE'),
        bearerToken,
      },
      exports: ['creds', 'claims'],
    })
    expect(claims.subject).toBe(need('MAINTAINERD_CONTRACT_CLIENT_ID'))
    expect((await verifyFor(await creds.token())).claims.client_id).toBe(pkjwt)
  })
})
