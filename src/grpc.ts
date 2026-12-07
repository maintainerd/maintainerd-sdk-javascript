// @maintainerd/maintainerd-sdk-javascript/grpc — Node.js only (>= 20).
//
// Typed gRPC clients for maintainerd-auth (ECO-041): the PDP (Authorize), the
// caller's policy bundle (GetMyPolicyBundle) and the control-plane services core
// drives (docs/integration/core.md in maintainerd-auth). The message and service
// types in ./gen are generated from auth's published buf module (ECO-040).
//
// Needs the optional peer dependencies @bufbuild/protobuf, @connectrpc/connect and
// @connectrpc/connect-node; the main and browser entries do not.

import { Code, ConnectError, createClient } from '@connectrpc/connect'
import type { CallOptions, Client, Interceptor, Transport } from '@connectrpc/connect'
import { createGrpcTransport } from '@connectrpc/connect-node'
import type { Credentials } from './credentials.js'
import { APIService } from './gen/maintainerd/auth/v1/api_pb.js'
import { AuthorizationService } from './gen/maintainerd/auth/v1/authorization_pb.js'
import { ClientService } from './gen/maintainerd/auth/v1/client_pb.js'
import { OAuthIntrospectionService } from './gen/maintainerd/auth/v1/oauth_pb.js'
import { PermissionService } from './gen/maintainerd/auth/v1/permission_pb.js'
import { PolicyService } from './gen/maintainerd/auth/v1/policy_pb.js'
import { RoleService } from './gen/maintainerd/auth/v1/role_pb.js'
import { ServiceService } from './gen/maintainerd/auth/v1/service_pb.js'
import type { ServicePolicyBundle } from './gen/maintainerd/auth/v1/service_pb.js'
import { SetupService } from './gen/maintainerd/auth/v1/setup_pb.js'
import { TenantService, TenantSettingService } from './gen/maintainerd/auth/v1/tenant_pb.js'
import { WorkloadIdentityFederationService } from './gen/maintainerd/auth/v1/workload_identity_pb.js'

export { Code, ConnectError } from '@connectrpc/connect'
export type { ServicePolicyBundle } from './gen/maintainerd/auth/v1/service_pb.js'

/** Auth cancels every call at 60 s; this SDK's default deadline is below it. */
export const DEFAULT_TIMEOUT_MS = 30_000

export interface AuthGrpcTransportOptions {
  /** auth's gRPC listener, e.g. "auth.internal:50051". Always TLS. */
  address: string
  /** PEM material. With the control plane on, auth requires a client certificate (cert + key). */
  tls?: { ca?: string | Uint8Array; cert?: string | Uint8Array; key?: string | Uint8Array }
  /**
   * The bearer for every call: a token minted with no audience (aud == client_id),
   * e.g. privateKeyJwt({...}) without `audience`. Omit it for the bootstrap, which
   * authenticates with withSetupToken instead.
   */
  credentials?: Credentials
  /** Default deadline per call (DEFAULT_TIMEOUT_MS). */
  timeoutMs?: number
}

/** Attaches `authorization: Bearer <token>` from the credentials. A minting error fails the call. */
export function bearerInterceptor(credentials: Credentials): Interceptor {
  return (next) => async (req) => {
    const token = await credentials.token()
    if (token) req.header.set('authorization', `Bearer ${token}`)
    return next(req)
  }
}

/** An HTTP/2 gRPC transport to auth over TLS (mutual TLS with `tls.cert` and `tls.key`). */
export function authGrpcTransport(opts: AuthGrpcTransportOptions): Transport {
  return createGrpcTransport({
    baseUrl: `https://${opts.address}`,
    nodeOptions: { ...opts.tls },
    interceptors: opts.credentials ? [bearerInterceptor(opts.credentials)] : [],
    defaultTimeoutMs: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS,
  })
}

/** Call options that carry SETUP_BOOTSTRAP_TOKEN for the SetupService bootstrap calls. */
export function withSetupToken(token: string, opts: CallOptions = {}): CallOptions {
  const headers = new Headers(opts.headers)
  headers.set('x-setup-token', token)
  return { ...opts, headers }
}

/** The PDP's answer. Every failure is a deny (`allowed: false`) carrying `error`. */
export interface Decision {
  allowed: boolean
  reason: string
  /** Version of the principal's policy set that was evaluated. */
  policyVersion: string
  /** The deciding deny, or every matching allow. */
  matchedStatements: string[]
  /** Set when the PDP could not answer; the decision is then a deny. */
  error?: ConnectError
  /** True when auth answered Unavailable: the decision could not be evaluated. */
  unavailable: boolean
}

/** Another principal of the caller's tenant. Needs policy:decision:query on it. */
export interface Principal {
  type: 'service' | 'user'
  /** A service name, or a user UUID. */
  id: string
}

export interface PolicyBundleOptions {
  /** Refresh interval for start() (default 30 000, auth's max-age). */
  intervalMs?: number
  /** How long the last bundle is served after the last successful refresh (default 120 000). */
  maxStaleMs?: number
}

/** current() found no bundle refreshed within maxStaleMs. Treat it as a deny. */
export class StaleBundleError extends Error {
  constructor(readonly lastError?: unknown) {
    super('maintainerd: policy bundle missing or stale')
    this.name = 'StaleBundleError'
  }
}

/**
 * The caller's own policy bundle for local evaluation. Refreshes conditionally
 * with the last ETag. Call refresh() on the iam.policy.updated,
 * iam.service.policy.assigned and iam.service.policy.removed events.
 */
export class PolicyBundleSource {
  private bundle?: ServicePolicyBundle
  private etag = ''
  private fetchedAt = 0
  private lastError: unknown
  private timer?: ReturnType<typeof setInterval>
  private readonly intervalMs: number
  private readonly maxStaleMs: number

  constructor(
    private readonly services: Pick<Client<typeof ServiceService>, 'getMyPolicyBundle'>,
    opts: PolicyBundleOptions = {},
  ) {
    this.intervalMs = opts.intervalMs ?? 30_000
    this.maxStaleMs = opts.maxStaleMs ?? 120_000
  }

  /** One conditional fetch. Rejects on failure; the previous bundle stays until maxStaleMs. */
  async refresh(): Promise<void> {
    const sent = this.etag
    try {
      const resp = await this.services.getMyPolicyBundle({ ifNoneMatch: sent })
      if (resp.notModified && !sent) throw new Error('maintainerd: policy bundle: not_modified without an ETag sent')
      if (!resp.notModified) {
        if (!resp.bundle) throw new Error('maintainerd: policy bundle: response carries no bundle')
        this.bundle = resp.bundle
        this.etag = resp.etag
      }
      this.fetchedAt = Date.now()
      this.lastError = undefined
    } catch (err) {
      this.lastError = err
      throw err
    }
  }

  /** Refresh now and every intervalMs until stop(). Failures are kept for current(). */
  start(): void {
    this.stop()
    const tick = () => void this.refresh().catch(() => {})
    tick()
    this.timer = setInterval(tick, this.intervalMs)
    // Node: the refresh timer must not keep the process alive.
    ;(this.timer as unknown as { unref?: () => void }).unref?.()
  }

  stop(): void {
    clearInterval(this.timer)
    this.timer = undefined
  }

  /** The current bundle and its ETag. Throws StaleBundleError past maxStaleMs. */
  current(): { bundle: ServicePolicyBundle; etag: string } {
    if (!this.bundle || Date.now() - this.fetchedAt > this.maxStaleMs) throw new StaleBundleError(this.lastError)
    return { bundle: this.bundle, etag: this.etag }
  }
}

export interface AuthGrpc {
  /** Asks the PDP about the caller, or about `principal`. Never rejects: a failure is a deny. */
  authorize(action: string, resource: string, principal?: Principal): Promise<Decision>
  /** A bundle source on this connection. Call start() for the timer. */
  policyBundle(opts?: PolicyBundleOptions): PolicyBundleSource
  /** One typed client per control-plane service. Errors are ConnectError; retry only Unavailable and ResourceExhausted. */
  control: {
    setup: Client<typeof SetupService>
    tenants: Client<typeof TenantService>
    tenantSettings: Client<typeof TenantSettingService>
    services: Client<typeof ServiceService>
    apis: Client<typeof APIService>
    permissions: Client<typeof PermissionService>
    policies: Client<typeof PolicyService>
    roles: Client<typeof RoleService>
    clients: Client<typeof ClientService>
    workloadIdentity: Client<typeof WorkloadIdentityFederationService>
    introspection: Client<typeof OAuthIntrospectionService>
  }
}

/** Builds the clients on a transport, normally authGrpcTransport({...}). */
export function authGrpc(transport: Transport): AuthGrpc {
  const pdp = createClient(AuthorizationService, transport)
  const control: AuthGrpc['control'] = {
    setup: createClient(SetupService, transport),
    tenants: createClient(TenantService, transport),
    tenantSettings: createClient(TenantSettingService, transport),
    services: createClient(ServiceService, transport),
    apis: createClient(APIService, transport),
    permissions: createClient(PermissionService, transport),
    policies: createClient(PolicyService, transport),
    roles: createClient(RoleService, transport),
    clients: createClient(ClientService, transport),
    workloadIdentity: createClient(WorkloadIdentityFederationService, transport),
    introspection: createClient(OAuthIntrospectionService, transport),
  }
  return {
    async authorize(action, resource, principal) {
      try {
        const r = await pdp.authorize({ action, resource, principal: principal?.id, principalType: principal?.type })
        return { allowed: r.allowed, reason: r.reason, policyVersion: r.policyVersion, matchedStatements: r.matchedStatements, unavailable: false }
      } catch (err) {
        const error = ConnectError.from(err)
        return {
          allowed: false,
          reason: error.message,
          policyVersion: '',
          matchedStatements: [],
          error,
          unavailable: error.code === Code.Unavailable,
        }
      }
    },
    policyBundle: (opts) => new PolicyBundleSource(control.services, opts),
    control,
  }
}
