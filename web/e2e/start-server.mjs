// Starts the real passlatch server for the end-to-end tests: a fresh data
// directory, the production front-end build and a known setup token.
// PASSLATCH_E2E_BIN points at the server binary. Postgres is used when
// PASSLATCH_DATABASE_URL is set (with PASSLATCH_DB_DRIVER=postgres).
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const bin = process.env.PASSLATCH_E2E_BIN;
if (!bin) {
  console.error('Set PASSLATCH_E2E_BIN to the passlatch server binary.');
  process.exit(2);
}
const port = process.env.E2E_PORT ?? '18300';
const data = mkdtempSync(join(tmpdir(), 'passlatch-e2e-'));
const child = spawn(resolve(bin), ['serve'], {
  stdio: 'inherit',
  env: {
    ...process.env,
    PASSLATCH_DATA_DIR: data,
    PASSLATCH_LISTEN: `127.0.0.1:${port}`,
    PASSLATCH_PUBLIC_URL: `http://localhost:${port}`,
    PASSLATCH_WEB_DIR: resolve('dist'),
    PASSLATCH_SETUP_TOKEN: 'e2e-setup-token-0123456789abcdef',
    PASSLATCH_LOG_FORMAT: 'text',
  },
});
const stop = () => {
  child.kill('SIGTERM');
  rmSync(data, { recursive: true, force: true });
};
process.on('SIGTERM', stop);
process.on('SIGINT', stop);
child.on('exit', (code) => {
  rmSync(data, { recursive: true, force: true });
  process.exit(code ?? 0);
});
