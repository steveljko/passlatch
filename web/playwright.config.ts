import { defineConfig } from '@playwright/test';

// End-to-end tests against the real server and the production build.
// Run `npm run build` first and set PASSLATCH_E2E_BIN. E2E_MODE picks
// single- or multi-user setup. PW_CHANNEL=chrome uses an installed Chrome.
const port = process.env.E2E_PORT ?? '18300';

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 90_000,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: `http://localhost:${port}`,
    channel: process.env.PW_CHANNEL || undefined,
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'node e2e/start-server.mjs',
    url: `http://localhost:${port}/readyz`,
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
