import { resolve } from 'node:path';
import { defineConfig } from 'vite';

// The in-page script: one self-contained classic script (content scripts
// cannot be modules), built next to the rest of the extension.
const hosts = process.env.PASSLATCH_EXT_TEST_HOSTS?.split(',').filter(Boolean) ?? [];

export default defineConfig({
  publicDir: false,
  define: { __EXT_TEST__: JSON.stringify(hosts.length > 0), __EXT_TEST_HOSTS__: JSON.stringify(hosts) },
  build: {
    emptyOutDir: false,
    target: 'es2022',
    sourcemap: false,
    lib: { entry: resolve(import.meta.dirname, 'src/extension/content/inline.ts'), formats: ['iife'], name: 'passlatchInline', fileName: () => 'inline.js' },
  },
});
