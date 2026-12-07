import { create } from '@bufbuild/protobuf'
import { createRouterTransport } from '@connectrpc/connect'
import type { HandlerContext } from '@connectrpc/connect'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { staticToken } from './credentials.js'
import { AuthorizationService } from './gen/maintainerd/auth/v1/authorization_pb.js'
import type { AuthorizeRequest } from './gen/maintainerd/auth/v1/authorization_pb.js'
import { GetMyPolicyBundleResponseSchema, ServicePolicyBundleSchema, ServiceService } from './gen/maintainerd/auth/v1/service_pb.js'
import type { GetMyPolicyBundleResponse } from './gen/maintainerd/auth/v1/service_pb.js'
import { SetupService } from './gen/maintainerd/auth/v1/setup_pb.js'
import { TenantService } from './gen/maintainerd/auth/v1/tenant_pb.js'
import {
  authGrpc,
  authGrpcTransport,
  bearerInterceptor,
  Code,
  ConnectError,
  DEFAULT_TIMEOUT_MS,
  PolicyBundleSource,
  StaleBundleError,
  withSetupToken,
} from './grpc.js'

afterEach(() => vi.useRealTimers())

const bundle = (version: string, etag: string): GetMyPolicyBundleResponse =>
  create(GetMyPolicyBundleResponseSchema, { bundle: create(ServicePolicyBundleSchema, { service: 'core', version }), etag })
const notModified = create(GetMyPolicyBundleResponseSchema, { notModified: true, etag: 'e1' })

describe('authorize', () => {
  it('maps the decision and asks about the caller by default', async () => {
    const seen: AuthorizeRequest[] = []
    const auth = authGrpc(
      createRouterTransport(({ service }) =>
        service(AuthorizationService, {
          authorize(req) {
            seen.push(req)
            return { allowed: true, reason: 'matched allow', policyVersion: 'v3', matchedStatements: ['read'] }
          },
        }),
      ),
    )
    const d = await auth.authorize('storage:object:read', 'mrn:storage:acme::bucket/photos')
    expect(d).toEqual({ allowed: true, reason: 'matched allow', policyVersion: 'v3', matchedStatements: ['read'], unavailable: false })
    expect(seen[0]).toMatchObject({ action: 'storage:object:read', resource: 'mrn:storage:acme::bucket/photos', principal: '', principalType: '' })

    await auth.authorize('doc:read', 'mrn:app:acme::doc/1', { type: 'user', id: '0190-user' })
    expect(seen[1]).toMatchObject({ principal: '0190-user', principalType: 'user' })
  })

  it.each([
    [Code.Unavailable, true],
    [Code.PermissionDenied, false],
  ])('fails closed on %s', async (code, unavailable) => {
    const auth = authGrpc(
      createRouterTransport(({ service }) =>
        service(AuthorizationService, {
          authorize() {
            throw new ConnectError('nope', code)
          },
        }),
      ),
    )
    const d = await auth.authorize('a:b', '*')
    expect(d.allowed).toBe(false)
    expect(d.unavailable).toBe(unavailable)
    expect(d.error?.code).toBe(code)
    expect(d.matchedStatements).toEqual([])
  })
})

describe('control', () => {
  it('builds one client per service and sends the setup token', async () => {
    const auth = authGrpc(
      createRouterTransport(({ service }) => {
        service(SetupService, {
          getSetupStatus(_req, ctx: HandlerContext) {
            if (ctx.requestHeader.get('x-setup-token') !== 'boot') throw new ConnectError('bad setup token', Code.Unauthenticated)
            return { isTenantSetup: true }
          },
        })
        service(TenantService, { getTenant: (req) => ({ tenant: { tenantId: req.tenantId, name: 'acme' } }) })
      }),
    )
    expect(Object.values(auth.control).every((c) => typeof c === 'object')).toBe(true)
    expect(Object.keys(auth.control)).toHaveLength(11)
    expect((await auth.control.tenants.getTenant({ tenantId: 't-1' })).tenant?.name).toBe('acme')
    await expect(auth.control.setup.getSetupStatus({})).rejects.toMatchObject({ code: Code.Unauthenticated })
    expect((await auth.control.setup.getSetupStatus({}, withSetupToken('boot'))).isTenantSetup).toBe(true)
  })

  it('withSetupToken keeps other call options and headers', () => {
    const opts = withSetupToken('boot', { timeoutMs: 5, headers: { 'x-request-id': 'r1' } })
    const headers = new Headers(opts.headers)
    expect(opts.timeoutMs).toBe(5)
    expect(headers.get('x-setup-token')).toBe('boot')
    expect(headers.get('x-request-id')).toBe('r1')
  })
})

describe('policy bundle', () => {
  const source = (resps: (GetMyPolicyBundleResponse | Error)[], opts = {}) => {
    const sent: string[] = []
    const services = {
      getMyPolicyBundle: vi.fn(async (req: { ifNoneMatch?: string }) => {
        sent.push(req.ifNoneMatch ?? '')
        const r = resps[Math.min(sent.length - 1, resps.length - 1)]!
        if (r instanceof Error) throw r
        return r
      }),
    }
    return { src: new PolicyBundleSource(services as never, opts), sent, services }
  }

  it('refreshes conditionally with the last ETag', async () => {
    const { src, sent } = source([bundle('v1', 'e1'), notModified, bundle('v2', 'e2')])
    expect(() => src.current()).toThrow(StaleBundleError)
    await src.refresh()
    await src.refresh()
    expect(src.current()).toMatchObject({ bundle: { version: 'v1' }, etag: 'e1' })
    await src.refresh()
    expect(src.current()).toMatchObject({ bundle: { version: 'v2' }, etag: 'e2' })
    expect(sent).toEqual(['', 'e1', 'e1'])
  })

  it('serves the last bundle until maxStaleMs, then fails closed with the refresh error', async () => {
    vi.useFakeTimers()
    const down = new ConnectError('down', Code.Unavailable)
    const { src } = source([bundle('v1', 'e1'), down], { maxStaleMs: 60_000 })
    await src.refresh()
    vi.advanceTimersByTime(30_000)
    await expect(src.refresh()).rejects.toBe(down)
    expect(src.current().bundle.version).toBe('v1')
    vi.advanceTimersByTime(31_000)
    try {
      src.current()
      expect.unreachable()
    } catch (err) {
      expect(err).toBeInstanceOf(StaleBundleError)
      expect((err as StaleBundleError).lastError).toBe(down)
    }
  })

  it.each([
    ['not_modified without an ETag sent', notModified],
    ['no bundle', create(GetMyPolicyBundleResponseSchema, { etag: 'e1' })],
  ])('rejects %s', async (_name, resp) => {
    const { src } = source([resp])
    await expect(src.refresh()).rejects.toThrow(/policy bundle/)
    expect(() => src.current()).toThrow(StaleBundleError)
  })

  it('start() refreshes now and on the interval until stop()', async () => {
    vi.useFakeTimers()
    const { src, services } = source([bundle('v1', 'e1'), new Error('down')], { intervalMs: 1_000 })
    src.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(src.current().etag).toBe('e1')
    await vi.advanceTimersByTimeAsync(2_000) // failing refreshes are swallowed
    expect(services.getMyPolicyBundle).toHaveBeenCalledTimes(3)
    src.stop()
    await vi.advanceTimersByTimeAsync(5_000)
    expect(services.getMyPolicyBundle).toHaveBeenCalledTimes(3)
  })

  it('authGrpc().policyBundle uses the defaults on the services client', async () => {
    vi.useFakeTimers()
    const auth = authGrpc(createRouterTransport(({ service }) => service(ServiceService, { getMyPolicyBundle: () => bundle('v1', 'e1') })))
    const src = auth.policyBundle()
    await src.refresh()
    vi.advanceTimersByTime(119_000)
    expect(src.current().bundle.service).toBe('core')
    vi.advanceTimersByTime(2_000)
    expect(() => src.current()).toThrow(StaleBundleError)
  })
})

describe('transport', () => {
  it('bearerInterceptor sets the token, and none for an anonymous credential', async () => {
    const next = vi.fn(async (req: { header: Headers }) => req.header.get('authorization'))
    const run = (token: string | null) =>
      bearerInterceptor({ token: async () => token })(next as never)({ header: new Headers() } as never) as unknown as Promise<string | null>
    expect(await run('t')).toBe('Bearer t')
    expect(await run(null)).toBeNull()
  })

  it('bearerInterceptor fails the call when the credential fails', async () => {
    const next = vi.fn()
    const failing = { token: () => Promise.reject(new Error('invalid_client')) }
    await expect(bearerInterceptor(failing)(next)({ header: new Headers() } as never)).rejects.toThrow('invalid_client')
    expect(next).not.toHaveBeenCalled()
  })

  it('authGrpcTransport builds a TLS transport with or without credentials', () => {
    expect(DEFAULT_TIMEOUT_MS).toBeLessThan(60_000)
    expect(authGrpcTransport({ address: 'localhost:50051' })).toBeDefined()
    expect(authGrpcTransport({ address: 'localhost:50051', credentials: staticToken('t'), timeoutMs: 5_000, tls: { ca: 'x' } })).toBeDefined()
  })
})
