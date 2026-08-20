import { defineConfig } from 'tsup'

// Two entry points:
//   index   — isomorphic core (works in browsers AND Node): credentials, token
//             verification, discovery, API client. No browser-only globals.
//   browser — the interactive OAuth2 login flow (uses window / sessionStorage).
export default defineConfig({
  entry: { index: 'src/index.ts', browser: 'src/browser.ts' },
  format: ['esm', 'cjs'],
  dts: true,
  clean: true,
  sourcemap: true,
  treeshake: true,
  target: 'es2021',
})
