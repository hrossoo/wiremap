import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The engine serves the API. In development it runs on a fixed port so this proxy can
// find it; in the packaged app the engine serves these files itself and no proxy is used.
const ENGINE = process.env.WIREMAP_ENGINE ?? 'http://127.0.0.1:8787'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: ENGINE, changeOrigin: true, ws: true },
    },
  },
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false },
})
