import { defineConfig } from '@playwright/test';

// The browser extension against the real server, in an installed Chrome.
// Needs PASSLATCH_E2E_BIN and `npm run build` like the other e2e tests.
const port = process.env.E2E_PORT ?? '18310';

export default defineConfig({
  testDir: 'e2e-extension',
  workers: 1,
  retries: 0,
  timeout: 180_000,
  reporter: 'list',
  use: { baseURL: `http://localhost:${port}` },
  webServer: {
    command: 'node e2e/start-server.mjs',
    env: { E2E_PORT: port },
    url: `http://localhost:${port}/readyz`,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
