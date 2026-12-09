import { describe, expect, it, vi } from 'vitest';
import { randomBytes } from '../../lib/crypto/bytes';

// storage.session (in memory) and storage.local (on disk). JSON round
// trips, as Chrome's storage does: Uint8Array or CryptoKey would not survive.
const session: Record<string, unknown> = {};
const local: Record<string, unknown> = {};
const area = (m: Record<string, unknown>) => ({
  get: async (k: string) => (k in m ? { [k]: JSON.parse(JSON.stringify(m[k])) } : {}),
  set: async (o: Record<string, unknown>) => void Object.assign(m, JSON.parse(JSON.stringify(o))),
});
vi.mock('./browser', () => ({ ext: { storage: { session: area(session), local: area(local) } } }));

const q = await import('./quick');
const { QUICK_KEY } = await import('./quick-store');
const flag = (e: string) => !!(session[QUICK_KEY] as Record<string, { pin?: unknown }> | undefined)?.[e]?.pin;

let n = 0;
const email = () => `user${++n}@example.test`;
const keysOf = () => ({ vaultKey: randomBytes(32), secretKey: randomBytes(16) });

describe('PIN unlock', () => {
  it('gives back the same keys, keeping them in memory only', async () => {
    const e = email();
    const k = keysOf();
    await q.setupPin(e, 'u1', '482913', k);
    expect(q.stateOf(await q.readRecord(e))).toEqual({ pin: true });
    expect(flag(e)).toBe(true);
    expect(local).toEqual({});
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
    expect(flag(e)).toBe(false);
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

describe('turning the PIN off', () => {
  it('removes it, and sign-out forgets it', async () => {
    const e = email();
    await q.setupPin(e, 'u1', '482913', keysOf());
    await q.removePin(e);
    expect(await q.readRecord(e)).toBeUndefined();
    await q.setupPin(e, 'u1', '482913', keysOf());
    await q.forgetQuick(e);
    expect(await q.readRecord(e)).toBeUndefined();
    expect(flag(e)).toBe(false);
  });

  it('starts over when the email now belongs to another account', async () => {
    const e = email();
    await q.setupPin(e, 'old-user', '482913', keysOf());
    const before = (await q.readRecord(e))!.pin!.salt;
    await q.setupPin(e, 'new-user', '271828', keysOf());
    const r = (await q.readRecord(e))!;
    expect(r.userId).toBe('new-user');
    expect(r.pin!.salt).not.toEqual(before);
  });
});
