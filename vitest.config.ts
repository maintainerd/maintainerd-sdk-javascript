import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    coverage: {
      provider: 'v8',
      include: ['src/**/*.ts'],
      // index/browser are pure re-export barrels (no logic to test); src/gen is
      // generated from auth's protos (npm run proto).
      exclude: ['src/**/*.test.ts', 'src/index.ts', 'src/browser.ts', 'src/gen/**'],
      reporter: ['text', 'text-summary'],
      // 100% line/function/statement coverage. Branch < 100 only reflects
      // trivial `x ?? fetch` default-argument fallbacks and optional-param
      // shortcuts, not untested logic.
      thresholds: {
        lines: 100,
        functions: 100,
        statements: 100,
        branches: 75,
      },
    },
  },
})
