import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

/// Tests run in Node by default, because the layout is plain arithmetic over a model and
/// needs no DOM. Only the tests of components pay for jsdom — matched by file name, so a
/// component test living beside the code it tests gets a DOM wherever that code is.
export default defineConfig({
  plugins: [react()],
  test: {
    environment: 'node',
    environmentMatchGlobs: [
      ['src/components/**', 'jsdom'],
      ['src/**/*.test.tsx', 'jsdom'],
    ],
    setupFiles: ['./src/test-setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    restoreMocks: true,
  },
})
