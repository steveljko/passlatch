import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { randomBytes, toBase64url } from '../../lib/crypto/bytes';

// storage.local, as the background script reads it.
const local: Record<string, unknown> = {};
vi.mock('./browser', () => ({
  ext: {
    storage: {
      local: {
        get: async (k: string) => (k in local ? { [k]: structuredClone(local[k]) } : {}),
        set: async (o: Record<string, unknown>) => void Object.assign(local, structuredClone(o)),
      },
    },
  },
}));

const q = await import('./quick');

let n = 0;
const email = () => `user${++n}@example.test`;
const keysOf = () => ({ vaultKey: randomBytes(32), secretKey: randomBytes(16) });

describe('PIN unlock', () => {
  it('gives back the same keys and sets the flag for the background', async () => {
    const e = email();
    const k = keysOf();
    await q.setupPin(e, 'u1', '482913', k);
    expect(q.stateOf(await q.readRecord(e))).toEqual({ touchId: false, pin: true, due: false });
    expect((local.quickUnlock as Record<string, true>)[e]).toBe(true);
    const got = await q.unlockWithPin(e, '482913');
    expect(got.vaultKey).toEqual(k.vaultKey);
    expect(got.secretKey).toEqual(k.secretKey);
  });

  it('counts wrong PINs, resets on success, and erases after five', async () => {
    const e = email();
    await q.setupPin(e, 'u1', 'tulip7', keysOf());
    await expect(q.unlockWithPin(e, 'tulip8')).rejects.toMatchObject({ left: 4 });
    await q.unlockWithPin(e, 'tulip7');
    expect((await q.readRecord(e))?.pin?.tries).toBe(0);
    for (const left of [4, 3, 2, 1]) await expect(q.unlockWithPin(e, '000001')).rejects.toMatchObject({ left });
    await expect(q.unlockWithPin(e, '000001')).rejects.toBeInstanceOf(q.PinErased);
    expect(await q.readRecord(e)).toBeUndefined();
    expect((local.quickUnlock as Record<string, true>)[e]).toBeUndefined();
    await expect(q.unlockWithPin(e, 'tulip7')).rejects.toBeInstanceOf(q.QuickUnavailable);
  });

  it('refuses short and obvious PINs', () => {
    expect(q.pinProblem('12345')).toMatch(/at least/);
    expect(q.pinProblem('111111')).toMatch(/easy/);
    expect(q.pinProblem('234567')).toMatch(/easy/);
    expect(q.pinProblem('654321')).toMatch(/easy/);
    expect(q.pinProblem('482913')).toBeNull();
  });
});

describe('master password every 14 days', () => {
  it('pauses quick unlock until the password is entered again', async () => {
    const e = email();
    await q.setupPin(e, 'u1', '482913', keysOf());
    const r = (await q.readRecord(e))!;
    expect(q.stateOf(r, r.passwordAt + 13 * 86_400_000).due).toBe(false);
    expect(q.stateOf(r, r.passwordAt + 15 * 86_400_000).due).toBe(true);

    vi.useFakeTimers({ now: r.passwordAt + 15 * 86_400_000, toFake: ['Date'] });
    await expect(q.unlockWithPin(e, '482913')).rejects.toThrow(/14 days/);
    await q.notePassword(e);
    expect(q.stateOf(await q.readRecord(e)).due).toBe(false);
    await expect(q.unlockWithPin(e, '482913')).resolves.toBeTruthy();
    vi.useRealTimers();
  });
});

describe('Touch ID unlock', () => {
  // A fake platform authenticator: the PRF is HMAC(secret, input), as in CTAP's hmac-secret.
  let secret: Uint8Array;
  let prfOnCreate: boolean;
  const ids = new Set<string>();
  const cred = (rawId: Uint8Array, input: ArrayBuffer | undefined, enabled: boolean) => ({
    rawId: rawId.buffer,
    getClientExtensionResults: () => ({ prf: { enabled, ...(input ? { results: { first: hmac(sha256, secret, new Uint8Array(input)).buffer } } : {}) } }),
  });
  type Opts = { publicKey: { extensions: { prf: { eval: { first: ArrayBuffer } } }; allowCredentials?: { id: ArrayBuffer }[] } };

  beforeEach(() => {
    secret = randomBytes(32);
    prfOnCreate = true;
    vi.stubGlobal('PublicKeyCredential', { isUserVerifyingPlatformAuthenticatorAvailable: async () => true });
    vi.stubGlobal('navigator', {
      credentials: {
        create: async (o: Opts) => {
          const id = randomBytes(16);
          ids.add(toBase64url(id));
          return cred(id, prfOnCreate ? o.publicKey.extensions.prf.eval.first : undefined, true);
        },
        get: async (o: Opts) => {
          const id = new Uint8Array(o.publicKey.allowCredentials![0]!.id);
          if (!ids.has(toBase64url(id))) throw new DOMException('no credential', 'NotAllowedError');
          return cred(id, o.publicKey.extensions.prf.eval.first, false);
        },
      },
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('wraps the keys with the PRF and opens them again', async () => {
    const e = email();
    const k = keysOf();
    await q.setupTouchId(e, 'u1', k);
    expect(q.stateOf(await q.readRecord(e)).touchId).toBe(true);
    const got = await q.unlockWithTouchId(e);
    expect(got.vaultKey).toEqual(k.vaultKey);
  });

  it('asks for the PRF on sign-in when creation does not give it', async () => {
    prfOnCreate = false;
    const e = email();
    const k = keysOf();
    await q.setupTouchId(e, 'u1', k);
    expect((await q.unlockWithTouchId(e)).secretKey).toEqual(k.secretKey);
  });

  it('fails cleanly when the authenticator gives another PRF', async () => {
    const e = email();
    await q.setupTouchId(e, 'u1', keysOf());
    secret = randomBytes(32);
    await expect(q.unlockWithTouchId(e)).rejects.toBeInstanceOf(q.QuickUnavailable);
  });

  it('says so when the browser has no platform authenticator', async () => {
    vi.stubGlobal('PublicKeyCredential', { isUserVerifyingPlatformAuthenticatorAvailable: async () => false });
    await expect(q.setupTouchId(email(), 'u1', keysOf())).rejects.toThrow(q.TOUCH_ID_UNSUPPORTED);
  });

  it('keeps a PIN next to it, and turns each off on its own', async () => {
    const e = email();
    await q.setupTouchId(e, 'u1', keysOf());
    await q.setupPin(e, 'u1', '482913', keysOf());
    await q.removeMethod(e, 'touchId');
    expect(q.stateOf(await q.readRecord(e))).toMatchObject({ touchId: false, pin: true });
    await q.forgetQuick(e);
    expect(await q.readRecord(e)).toBeUndefined();
  });

  it('starts over when the email now belongs to another account', async () => {
    const e = email();
    await q.setupPin(e, 'old-user', '482913', keysOf());
    await q.setupTouchId(e, 'new-user', keysOf());
    expect(q.stateOf(await q.readRecord(e))).toMatchObject({ touchId: true, pin: false });
  });
});
