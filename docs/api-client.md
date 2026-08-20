# API client

`ApiClient` is a thin wrapper over `fetch` that attaches the maintainerd token,
parses JSON, and gives you one place to handle 401s. It is isomorphic — use it in
the browser or in Node. It is intentionally small; if you have your own HTTP layer,
you can skip it and just call `getToken()` yourself.

## Construct

```ts
import { ApiClient } from '@maintainerd/maintainerd-sdk-javascript'

const api = new ApiClient({
  baseUrl: 'https://core.maintainerd.local/api/v1',
  getToken: () => creds.token(),        // any () => Promise<string | null>
  onUnauthorized: () => auth.login(),   // optional: called on a 401
  withCredentials: false,               // true for cookie-mode (send cookies)
})
```

See the [configuration reference](./configuration.md#apiclient) for each field.

## Requests

```ts
await api.get('/tenants')
await api.get('/tenants', { query: { page: 2, q: 'acme' } })
await api.post('/tenants', { name: 'Acme' })
await api.patch('/tenants/42', { name: 'Acme Corp' })
await api.delete('/tenants/42')

// escape hatch for anything else (headers, method, etc.):
await api.request('/custom', { method: 'PUT', body: { ... }, headers: { 'X-Foo': 'bar' } })
```

Each method returns the parsed JSON body (typed as the generic you pass, e.g.
`api.get<Tenant[]>('/tenants')`).

## How auth is attached

- **Bearer mode:** before each request, `getToken()` is awaited; if it returns a
  token, `Authorization: Bearer <token>` is set. If it returns `null`, no header is
  added (the request goes out anonymously — useful for public endpoints).
- **Cookie mode:** set `withCredentials: true` and omit `getToken`. The client sends
  `credentials: 'include'` so the browser attaches the httpOnly auth cookies; auth
  reads them server-side.

## Handling 401

If the server responds `401`, the client calls `onUnauthorized` (if provided) and
throws. Wire it to your re-auth path:

```ts
const api = new ApiClient({
  baseUrl: '/api/v1',
  getToken: () => auth.getAccessToken(),
  onUnauthorized: () => auth.login(), // bounce the user back to the identity app
})
```

Because `getToken` (via `OAuthClient.getAccessToken`) already refreshes an expired
token, a 401 typically means the session is genuinely gone — hence re-login rather
than a silent retry.

## Custom fetch

Pass your own `fetch` for testing, tracing, or a non-standard runtime:

```ts
new ApiClient({ baseUrl, getToken, fetch: myInstrumentedFetch })
```
