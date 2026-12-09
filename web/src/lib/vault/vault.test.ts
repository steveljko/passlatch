// The vault store against the mock backend: real crypto, real request code.
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { api, call, setCsrf } from '../api/client';
import { changeMasterPassword, opaqueLogin, unlockWithPassword, WrongCredentials, WrongSecretKey } from '../app/account';
import { DEFAULT_KDF, type KdfParams } from '../crypto/kdf';
import { fromBase64, toBase64 } from '../crypto/bytes';
import { decodePublicBundle } from '../crypto/keys';
import { keys } from '../crypto/session';
import { sealItemKeyFor } from '../crypto/sharing';
import { generateSecretKey } from '../crypto/secretkey';
import { DEMO, FRIEND, installMock } from './mock/seed';
import { state } from './mock/server';
import { ConflictError, vault } from './store.svelte';
import { newItemData } from './types';

let demoSecretKey: Uint8Array;
let friendSecretKey: Uint8Array;

beforeAll(async () => {
  await installMock();
  const { storedSecretKey, openWithDeviceKey } = await import('../crypto/device');
  demoSecretKey = await openWithDeviceKey((await storedSecretKey(DEMO.email))!);
  // The seed does not keep the friend's Secret Key; re-create the friend with a known one by signing up fresh.
  friendSecretKey = generateSecretKey();
}, 60_000);

afterEach(() => {
  keys.lock();
  vault.clear();
  state.session = null;
});

async function signIn(email: string, password: string, sk: Uint8Array) {
  const s = await opaqueLogin(email, password);
  setCsrf(s.csrfToken);
  await unlockWithPassword(s.keys!, password, sk);
  await vault.open(s.user.id!, email, { offlineCache: false });
  return s;
}

describe('vault store (mock backend)', () => {
  it('decrypts the seeded vault: own, shared, folders, favourites', async () => {
    await signIn(DEMO.email, DEMO.password, demoSecretKey);
    expect(vault.items.length).toBe(40);
    expect(vault.unreadable).toBe(0);
    expect(vault.meta.folders.map((f) => f.name)).toContain('Production');
    expect(vault.meta.favorites).toHaveLength(4);
    const shared = vault.items.filter((i) => i.permission !== 'owner');
    expect(shared.map((i) => i.data.name).sort()).toEqual(['Family Netflix', 'Home Wi-Fi', 'Water utility']);
    expect(shared.find((i) => i.data.name === 'Home Wi-Fi')!.permission).toBe('read');
  });

  it('stores only ciphertext on the server', async () => {
    const all = JSON.stringify([...state.items.values()]) + JSON.stringify([...state.users.values()]);
    for (const secret of ['gH7$kQ2!vLm9#xPw4zR8', 'GitHub', 'Production', DEMO.password, 'Recovery codes']) expect(all).not.toContain(secret);
  });

  it('rejects a wrong password and a wrong Secret Key', async () => {
    await expect(opaqueLogin(DEMO.email, 'nope')).rejects.toThrow(WrongCredentials);
    await expect(opaqueLogin('nobody@passlatch.dev', 'nope')).rejects.toThrow(WrongCredentials);
    const s = await opaqueLogin(DEMO.email, DEMO.password);
    await expect(unlockWithPassword(s.keys!, DEMO.password, generateSecretKey())).rejects.toThrow(WrongSecretKey);
  });

  it('creates, updates with versions, detects conflicts, deletes', async () => {
    await signIn(DEMO.email, DEMO.password, demoSecretKey);
    const id = await vault.create(newItemData({ name: 'Marker', password: 'pw-1' }));
    let it = vault.get(id)!;
    expect(it.version).toBe(1);
    await vault.update(id, 1, { ...it.data, password: 'pw-2' });
    it = vault.get(id)!;
    expect(it.version).toBe(2);
    expect(it.data.password).toBe('pw-2');
    // Someone else saved version 3 meanwhile; saving on top of 2 again conflicts.
    await vault.update(id, 2, { ...it.data, password: 'pw-elsewhere' });
    const err = await vault.update(id, 2, { ...it.data, password: 'pw-mine' }).catch((e) => e);
    expect(err).toBeInstanceOf(ConflictError);
    expect((err as ConflictError).theirs?.data.password).toBe('pw-elsewhere');
    await vault.remove(vault.get(id)!);
    expect(vault.get(id)).toBeUndefined();
  });

  it('shares, revokes with key rotation, and syncs removal to the recipient', async () => {
    // A recipient whose Secret Key we know.
    const { signUp } = await import('../app/account');
    state.signupPolicy = 'open';
    const recipient = await signUp('pat@passlatch.dev', 'pat-password-long', undefined, { memory: 19456, iterations: 2 });
    state.signupPolicy = 'invite';
    friendSecretKey = recipient.secretKey;

    await signIn(DEMO.email, DEMO.password, demoSecretKey);
    const id = await vault.create(newItemData({ name: 'Team secret', password: 'shared-pw' }));
    await vault.share(vault.get(id)!, 'pat@passlatch.dev', 'edit');
    await vault.share(vault.get(id)!, FRIEND.email, 'read');
    const before = await vault.accessList(id);
    expect(before.map((a) => a.permission).sort()).toEqual(['edit', 'owner', 'read']);
    keys.lock();
    vault.clear();

    await signIn('pat@passlatch.dev', 'pat-password-long', friendSecretKey);
    expect(vault.items.find((i) => i.id === id)?.data.password).toBe('shared-pw');
    // Signed by the owner, but waiting to be accepted before autofill sees it.
    await vault.checkShares();
    const got = vault.get(id)!;
    expect(vault.shareInfo(got)).toEqual({ sender: DEMO.email, status: 'unverified', accepted: false });
    expect(vault.usable(got)).toBe(false);
    await vault.accept(got);
    expect(vault.usable(vault.get(id)!)).toBe(true);
    expect(vault.meta.contacts?.[DEMO.email]?.verified).toBe(false); // pinned on first use
    const patVaultCursorItems = vault.items.length;
    keys.lock();
    vault.clear();

    // Owner revokes pat with rotation: re-encrypted, friend keeps access.
    await signIn(DEMO.email, DEMO.password, demoSecretKey);
    const patId = before.find((a) => a.email === 'pat@passlatch.dev')!.userId;
    await vault.revoke(vault.get(id)!, patId, true);
    const after = await vault.accessList(id);
    expect(after.map((a) => a.email).sort()).toEqual([DEMO.email, FRIEND.email].sort());
    expect(vault.get(id)!.data.password).toBe('shared-pw');
    keys.lock();
    vault.clear();

    await signIn('pat@passlatch.dev', 'pat-password-long', friendSecretKey);
    expect(vault.items.length).toBe(patVaultCursorItems - 1);
  });

  it('marks a share signed in someone else\'s name as invalid and will not accept it', async () => {
    await signIn(DEMO.email, DEMO.password, demoSecretKey);
    const id = await vault.create(newItemData({ name: 'Your bank (really)', url: 'https://bank.example', password: 'x' }));
    const pat = await vault.lookup('pat@passlatch.dev');
    // DEMO signs, but claims to be FRIEND.
    const forged = sealItemKeyFor({ email: FRIEND.email, priv: keys.privateKeys()! }, decodePublicBundle(fromBase64(pat.publicKey!)), keys.itemKey(id)!, id);
    await call(api.POST('/items/{id}/access', { params: { path: { id } }, body: { userId: pat.userId!, wrappedItemKey: toBase64(forged), permission: 'read' } }));
    keys.lock();
    vault.clear();

    await signIn('pat@passlatch.dev', 'pat-password-long', friendSecretKey);
    await vault.checkShares();
    const got = vault.get(id)!;
    expect(vault.shareInfo(got)?.status).toBe('invalid');
    expect(vault.usable(got)).toBe(false);
    await expect(vault.accept(got)).rejects.toThrow(/cannot be accepted/);
  });

  it('raises KDF settings below this client\'s defaults when the password changes', async () => {
    const s = await signIn('pat@passlatch.dev', 'pat-password-long', friendSecretKey);
    expect((s.keys!.kdfParams as KdfParams).memory).toBeLessThan(DEFAULT_KDF.memory);
    const km = await changeMasterPassword('pat@passlatch.dev', s.keys!, 'pat-password-long', 'pat-new-password-long');
    const p = km.kdfParams as KdfParams;
    expect(p.memory).toBeGreaterThanOrEqual(DEFAULT_KDF.memory);
    expect(p.iterations).toBeGreaterThanOrEqual(DEFAULT_KDF.iterations);
    keys.lock();
    vault.clear();
    await signIn('pat@passlatch.dev', 'pat-new-password-long', friendSecretKey);
    expect(keys.unlocked).toBe(true);
  }, 60_000);
});
