import { defineConfig } from 'vitest/config';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The production build has to run under the server's CSP:
// script-src 'self' 'wasm-unsafe-eval'; style-src 'self';
// require-trusted-types-for 'script'. So: no inline scripts or styles,
// DOM built element by element (no innerHTML templates), relative base.
export default defineConfig({
  base: './',
  plugins: [
    svelte({
      compilerOptions: { fragments: 'tree', css: 'external' },
    }),
  ],
  worker: { format: 'es' },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': { target: process.env.PASSLATCH_DEV_SERVER ?? 'http://localhost:8080', changeOrigin: false },
    },
  },
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
    setupFiles: ['src/test-setup.ts'],
    testTimeout: 30000,
  },
});
