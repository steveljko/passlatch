// Account crypto flows that talk to the server: creating an account (setup
// or sign-up), OPAQUE sign-in, unlocking, changing the master password.
// The master password only ever reaches OPAQUE and the local KDF.
import { api, call, type KeyMaterial, type Session } from '../api/client';
import { fromBase64, toBase64, wipe } from '../crypto/bytes';
import { DEFAULT_KDF, newKdfParams, type KdfParams } from '../crypto/kdf';
import { encodePublicBundle, generateAccountKeys, generateVaultKey, unwrapPrivateKeys, unwrapVaultKey, wrapPrivateKeys, wrapVaultKey } from '../crypto/keys';
import { formatSecretKey, generateSecretKey } from '../crypto/secretkey';
import { keys } from '../crypto/session';
import { slow } from '../crypto/slow';

export const normalizeEmail = (e: string): string => e.trim().toLowerCase();

export class WrongCredentials extends Error {
  constructor() {
    super('That email and master password do not match.');
    this.name = 'WrongCredentials';
  }
}

export class WrongSecretKey extends Error {
  constructor() {
    super('The Secret Key does not match this account.');
    this.name = 'WrongSecretKey';
  }
}

export interface NewAccount {
  keyMaterial: KeyMaterial;
  secretKey: Uint8Array;
  formattedSecretKey: string;
}

/** Everything sign-up creates on the device before talking to the server. */
export async function prepareAccount(password: string, kdf: Partial<Omit<KdfParams, 'salt' | 'algorithm'>> = {}): Promise<NewAccount> {
  const secretKey = generateSecretKey();
  const vaultKey = generateVaultKey();
  const { priv } = generateAccountKeys();
  const kdfParams = newKdfParams(kdf);
  const wrappingKey = await slow({ op: 'wrapping-key', password, secretKey, kdf: kdfParams });
  try {
    return {
      secretKey,
      formattedSecretKey: formatSecretKey(secretKey),
      keyMaterial: {
        kdfParams,
        wrappedVaultKey: toBase64(wrapVaultKey(wrappingKey, vaultKey)),
        publicKey: toBase64(encodePublicBundle(priv)),
        wrappedPrivateKey: toBase64(wrapPrivateKeys(vaultKey, priv)),
      },
    };
  } finally {
    wipe(wrappingKey, vaultKey, priv.kemSeed, priv.sigSeed);
  }
}

/** OPAQUE registration around a server start/finish pair. */
async function opaqueRegister(email: string, password: string, start: (request: string) => Promise<{ registrationId: string; registrationResponse: string }>) {
  const rs = await slow({ op: 'opaque-register-start', password });
  const s = await start(rs.request);
  const { record } = await slow({ op: 'opaque-register-finish', password, state: rs.state, response: s.registrationResponse, email });
  return { registrationId: s.registrationId, registrationRecord: record };
}

export interface SetupChoices {
  setupToken: string;
  mode?: 'single' | 'multi';
  publicUrl?: string;
  signupPolicy?: 'open' | 'invite' | 'closed';
}

export async function createFirstAccount(email: string, password: string, setup: SetupChoices, kdf = {}): Promise<NewAccount> {
  email = normalizeEmail(email);
  const acct = await prepareAccount(password, kdf);
  const reg = await opaqueRegister(email, password, (registrationRequest) => call(api.POST('/setup/start', { body: { setupToken: setup.setupToken, email, registrationRequest } })));
  await call(api.POST('/setup', { body: { ...acct.keyMaterial, ...reg, ...setup } }));
  return acct;
}

export async function signUp(email: string, password: string, inviteToken?: string, kdf = {}): Promise<NewAccount> {
  email = normalizeEmail(email);
  const acct = await prepareAccount(password, kdf);
  const reg = await opaqueRegister(email, password, (registrationRequest) =>
    call(api.POST('/auth/register/start', { body: { email, registrationRequest, ...(inviteToken ? { inviteToken } : {}) } })),
  );
  await call(api.POST('/auth/register/finish', { body: { ...acct.keyMaterial, ...reg } }));
  return acct;
}

/** OPAQUE login. Throws WrongCredentials for an unknown email or wrong password alike. */
export async function opaqueLogin(email: string, password: string, device?: { deviceId?: string; deviceName?: string }): Promise<Session> {
  email = normalizeEmail(email);
  const ls = await slow({ op: 'opaque-login-start', password });
  const l1 = await call(api.POST('/auth/login/start', { body: { email, ke1: ls.request } }));
  const fin = await slow({ op: 'opaque-login-finish', password, state: ls.state, response: l1.ke2, email });
  if (!fin) throw new WrongCredentials();
  try {
    return await call(api.POST('/auth/login/finish', { body: { loginId: l1.loginId, ke3: fin.ke3, ...device } }));
  } catch (err) {
    if ((err as { status?: number }).status === 401) throw new WrongCredentials();
    throw err;
  }
}

/** Derive the wrapping key and open the vault. Puts the keys in crypto/session. */
export async function unlockWithPassword(km: KeyMaterial, password: string, secretKey: Uint8Array): Promise<void> {
  const wrappingKey = await slow({ op: 'wrapping-key', password, secretKey, kdf: km.kdfParams as KdfParams });
  let vaultKey: Uint8Array;
  try {
    vaultKey = unwrapVaultKey(wrappingKey, fromBase64(km.wrappedVaultKey));
  } catch {
    throw new WrongSecretKey();
  } finally {
    wipe(wrappingKey);
  }
  openWithVaultKey(km, vaultKey, secretKey);
}

export function openWithVaultKey(km: KeyMaterial, vaultKey: Uint8Array, secretKey: Uint8Array): void {
  const priv = km.wrappedPrivateKey ? unwrapPrivateKeys(vaultKey, fromBase64(km.wrappedPrivateKey)) : null;
  keys.set({ vaultKey, secretKey: secretKey.slice(), priv });
}

/**
 * Change the master password: a fresh OPAQUE login with the current one,
 * then a new OPAQUE record and the vault key re-wrapped under the new
 * wrapping key, sent together. Items are not re-encrypted.
 */
export async function changeMasterPassword(email: string, km: KeyMaterial, current: string, next: string): Promise<KeyMaterial> {
  await opaqueLogin(email, current);
  // Keep stronger settings the account already has, but never go below
  // this client's defaults: the server supplies km and could lower them.
  const cur = km.kdfParams as KdfParams;
  const kdfParams = newKdfParams({ memory: Math.max(cur.memory, DEFAULT_KDF.memory), iterations: Math.max(cur.iterations, DEFAULT_KDF.iterations) });
  const wrappingKey = await slow({ op: 'wrapping-key', password: next, secretKey: keys.secretKey(), kdf: kdfParams });
  const wrappedVaultKey = toBase64(wrapVaultKey(wrappingKey, keys.vaultKey()));
  wipe(wrappingKey);
  const reg = await opaqueRegister(normalizeEmail(email), next, (registrationRequest) => call(api.POST('/account/password/start', { body: { registrationRequest } })));
  await call(api.POST('/account/password/finish', { body: { ...reg, kdfParams, wrappedVaultKey } }));
  return { ...km, kdfParams, wrappedVaultKey };
}
