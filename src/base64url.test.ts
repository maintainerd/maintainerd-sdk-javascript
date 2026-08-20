import { describe, it, expect } from 'vitest'
import {
  base64UrlEncode,
  base64UrlEncodeString,
  base64UrlDecode,
  base64UrlDecodeToString,
  base64Decode,
} from './base64url.js'

describe('base64url', () => {
  it('round-trips bytes', () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 255])
    expect(Array.from(base64UrlDecode(base64UrlEncode(bytes)))).toEqual([0, 1, 2, 250, 255])
  })

  it('round-trips unicode strings', () => {
    const s = 'héllo·world·🔐'
    expect(base64UrlDecodeToString(base64UrlEncodeString(s))).toBe(s)
  })

  it('produces url-safe output (no + / =)', () => {
    const s = base64UrlEncode(new Uint8Array([251, 255, 254, 253]))
    expect(s).not.toMatch(/[+/=]/)
  })

  it('base64Decode decodes standard base64', () => {
    expect(new TextDecoder().decode(base64Decode(btoa('abc')))).toBe('abc')
  })
})
