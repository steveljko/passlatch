import { resolve } from 'node:path';
import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// The browser extension: popup, options page, background script and
// Chrome's offscreen page. scripts/build-extension.mjs runs this build and
// adds a manifest for each browser.
const root = resolve(import.meta.dirname, 'src/extension');

export default defineConfig({
  root,
  base: './',
  publicDir: resolve(root, 'public'),
  // Test builds let the popup be told which tab to fill (it is opened as a page).
  define: { __EXT_TEST__: JSON.stringify(!!process.env.PASSLATCH_EXT_TEST_HOSTS) },
  plugins: [svelte({ compilerOptions: { fragments: 'tree', css: 'external' } })],
  worker: { format: 'es' },
  build: {
    outDir: resolve(import.meta.dirname, 'dist-extension/build'),
    emptyOutDir: true,
    target: 'es2022',
    assetsInlineLimit: 0,
    modulePreload: false,
    sourcemap: false,
    rollupOptions: {
      input: {
        popup: resolve(root, 'popup.html'),
        options: resolve(root, 'options.html'),
        offscreen: resolve(root, 'offscreen.html'),
        touchid: resolve(root, 'touchid.html'),
        background: resolve(root, 'background.ts'),
      },
      output: {
        entryFileNames: (c) => (c.name === 'background' ? 'background.js' : 'assets/[name]-[hash].js'),
      },
    },
  },
});
