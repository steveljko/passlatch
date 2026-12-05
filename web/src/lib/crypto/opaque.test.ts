// OPAQUE client tests. The in-process test checks the client against the
// library's own server; the interop test runs the client against the real
// passlatch server binary (bytemare/opaque) when PASSLATCH_SERVER_BIN is set.
import * as opaque from '@serenity-kit/opaque';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { b64ToB64url, b64urlToB64, randomBytes, toBase64 } from './bytes';
import { runOp } from './worker-ops';

describe('OPAQUE client (in process)', () => {
  it('registers and logs in; a wrong password fails on the client', async () => {
    await opaque.ready;
    const serverSetup = opaque.server.createSetup();
    const email = 'a@example.com';
    const rs = (await runOp({ op: 'opaque-register-start', password: 'pw' })) as { state: string; request: string };
    const { registrationResponse } = opaque.server.createRegistrationResponse({ serverSetup, userIdentifier: email, registrationRequest: b64ToB64url(rs.request) });
    const { record } = (await runOp({ op: 'opaque-register-finish', password: 'pw', state: rs.state, response: b64urlToB64(registrationResponse), email })) as { record: string };
    const login = async (pw: string) => {
      const ls = (await runOp({ op: 'opaque-login-start', password: pw })) as { state: string; request: string };
      const srv = opaque.server.startLogin({ serverSetup, registrationRecord: b64ToB64url(record), startLoginRequest: b64ToB64url(ls.request), userIdentifier: email, identifiers: { client: email } });
      return runOp({ op: 'opaque-login-finish', password: pw, state: ls.state, response: b64urlToB64(srv.loginResponse), email });
    };
    expect(await login('pw')).toMatchObject({ ke3: expect.any(String) });
    expect(await login('wrong')).toBeNull();
  });
});

const bin = process.env.PASSLATCH_SERVER_BIN;

describe.runIf(!!bin)('OPAQUE interop with the passlatch server', () => {
  const port = 18000 + Math.floor(Math.random() * 1000);
  const base = `http://127.0.0.1:${port}/api/v1`;
  const token = toBase64(randomBytes(18));
  let proc: ChildProcess;
  let dir: string;

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'passlatch-interop-'));
    proc = spawn(bin!, ['serve'], {
      env: { ...process.env, PASSLATCH_DATA_DIR: dir, PASSLATCH_LISTEN: `127.0.0.1:${port}`, PASSLATCH_PUBLIC_URL: `http://localhost:${port}`, PASSLATCH_SETUP_TOKEN: token, PASSLATCH_LOG_LEVEL: 'error' },
      stdio: 'ignore',
    });
    for (let i = 0; i < 100; i++) {
      try {
        if ((await fetch(`http://127.0.0.1:${port}/healthz`)).ok) return;
      } catch {
        /* not up yet */
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error('server did not start');
  });
  afterAll(() => {
    proc?.kill();
    rmSync(dir, { recursive: true, force: true });
  });

  const post = async (path: string, body: unknown) => {
    const r = await fetch(base + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, body: (await r.json().catch(() => null)) as Record<string, string> };
  };

  it('registers through setup, logs in, and rejects a wrong password', async () => {
    const email = 'interop@example.com';
    const password = 'correct horse battery staple';
    const rs = (await runOp({ op: 'opaque-register-start', password })) as { state: string; request: string };
    const s1 = await post('/setup/start', { setupToken: token, email, registrationRequest: rs.request });
    expect(s1.status).toBe(200);
    const { record } = (await runOp({ op: 'opaque-register-finish', password, state: rs.state, response: s1.body.registrationResponse!, email })) as { record: string };
    const rnd = (n: number) => toBase64(randomBytes(n));
    const s2 = await post('/setup', {
      setupToken: token, registrationId: s1.body.registrationId, registrationRecord: record, mode: 'single',
      kdfParams: { algorithm: 'argon2id', memory: 65536, iterations: 3, parallelism: 1, salt: rnd(16) },
      wrappedVaultKey: rnd(72), publicKey: rnd(1313), wrappedPrivateKey: rnd(105),
    });
    expect(s2.status).toBe(201);

    const login = async (pw: string) => {
      const ls = (await runOp({ op: 'opaque-login-start', password: pw })) as { state: string; request: string };
      const l1 = await post('/auth/login/start', { email, ke1: ls.request });
      expect(l1.status).toBe(200);
      const fin = (await runOp({ op: 'opaque-login-finish', password: pw, state: ls.state, response: l1.body.ke2!, email })) as { ke3: string } | null;
      if (!fin) return 'rejected by client';
      return (await post('/auth/login/finish', { loginId: l1.body.loginId, ke3: fin.ke3 })).status;
    };
    expect(await login(password)).toBe(200);
    expect(await login('not the password')).toBe('rejected by client');
    // Unknown accounts get a well-formed fake response the client rejects.
    const ls = (await runOp({ op: 'opaque-login-start', password })) as { state: string; request: string };
    const l1 = await post('/auth/login/start', { email: 'nobody@example.com', ke1: ls.request });
    expect(l1.status).toBe(200);
    expect(await runOp({ op: 'opaque-login-finish', password, state: ls.state, response: l1.body.ke2!, email: 'nobody@example.com' })).toBeNull();
  });
});
