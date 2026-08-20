import { describe, it, expect, vi } from 'vitest'
import { ApiClient } from './apiClient.js'

function mockFetch(res: () => Response) {
  return vi.fn(async () => res()) as unknown as typeof fetch
}
function calls(f: typeof fetch) {
  return (f as unknown as { mock: { calls: [string, RequestInit][] } }).mock.calls
}

describe('ApiClient', () => {
  it('attaches a bearer token, joins the URL, and parses JSON', async () => {
    const f = mockFetch(() => new Response(JSON.stringify({ ok: true }), { status: 200 }))
    const api = new ApiClient({ baseUrl: 'https://api/', getToken: async () => 'TK', fetch: f })
    expect(await api.get('/x')).toEqual({ ok: true })
    expect(calls(f)[0]?.[0]).toBe('https://api/x')
    expect(new Headers(calls(f)[0]?.[1].headers).get('Authorization')).toBe('Bearer TK')
  })

  it('cookie mode sends credentials:include and no auth header', async () => {
    const f = mockFetch(() => new Response('{}', { status: 200 }))
    await new ApiClient({ baseUrl: 'https://api', withCredentials: true, fetch: f }).get('/x')
    expect(calls(f)[0]?.[1].credentials).toBe('include')
    expect(new Headers(calls(f)[0]?.[1].headers).get('Authorization')).toBeNull()
  })

  it('sends bodies and methods for post/patch/delete', async () => {
    const f = mockFetch(() => new Response('{}', { status: 200 }))
    const api = new ApiClient({ baseUrl: 'https://api', fetch: f })
    await api.post('/x', { a: 1 })
    await api.patch('/y', { b: 2 })
    await api.delete('/z')
    expect(calls(f)[0]?.[1].method).toBe('POST')
    expect(calls(f)[0]?.[1].body).toBe('{"a":1}')
    expect(calls(f)[1]?.[1].method).toBe('PATCH')
    expect(calls(f)[2]?.[1].method).toBe('DELETE')
  })

  it('on 401 calls onUnauthorized and throws', async () => {
    const onUnauthorized = vi.fn()
    const f = mockFetch(() => new Response('', { status: 401 }))
    await expect(new ApiClient({ baseUrl: 'x', onUnauthorized, fetch: f }).get('/x')).rejects.toThrow(/unauthorized/)
    expect(onUnauthorized).toHaveBeenCalledOnce()
  })

  it('surfaces the error body message on failure', async () => {
    const f = mockFetch(() => new Response(JSON.stringify({ error: 'nope' }), { status: 400 }))
    await expect(new ApiClient({ baseUrl: 'x', fetch: f }).get('/x')).rejects.toThrow(/nope/)
  })

  it('handles an empty 200 body', async () => {
    const f = mockFetch(() => new Response('', { status: 200 }))
    expect(await new ApiClient({ baseUrl: 'x', fetch: f }).get('/x')).toBeUndefined()
  })
})
