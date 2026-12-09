// Quick unlock for the extension: a PIN instead of the master password,
// after the extension has been signed in once.
//
// Argon2id of the PIN seals the vault key and the Secret Key. The sealed
// keys live in storage.session only: in memory, readable by the
// extension's own pages, and gone when the browser closes. They are never
// written to disk, where a copy of the browser profile could be attacked
// offline with nothing but PIN guesses between it and the vault. Five
// wrong PINs erase them.
//
// It does not replace the server sign-in (OPAQUE needs the master password),
// so it works only while the server session lasts: until the browser closes
// (the session token is kept in memory too) or the server ends the session.
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { openPacked, sealPacked } from '../../lib/crypto/aead';
import { concat, fromBase64, randomBytes, toBase64, utf8, wipe } from '../../lib/crypto/bytes';
import { slow } from '../../lib/crypto/slow';
import { ext } from './browser';
import { QUICK_KEY } from './quick-store';

export const MAX_PIN_TRIES = 5;
export const MIN_PIN_LENGTH = 6;
/** Argon2id for the PIN: 64 MiB, 3 passes, as for the master password. */
const PIN_KDF = { memory: 65536, iterations: 3 } as const;
const VAULT_KEY_BYTES = 32;
const SECRET_KEY_BYTES = 16;

/** Binary fields are base64: storage.session keeps JSON values only. */
interface PinWrap {
  salt: string;
  memory: number;
  iterations: number;
  sealed: string;
  tries: number;
}

export interface QuickRecord {
  v: 2;
  email: string;
  userId: string;
  pin?: PinWrap;
}

export interface QuickState {
  pin: boolean;
}

/** The keys quick unlock hands back. */
export interface Unwrapped {
  vaultKey: Uint8Array;
  secretKey: Uint8Array;
}

export class WrongPin extends Error {
  constructor(readonly left: number) {
    super(left === 1 ? 'Wrong PIN. One try left before the PIN is turned off.' : `Wrong PIN. ${left} tries left.`);
  }
}
export class PinErased extends Error {
  constructor() {
    super('Too many wrong PINs, so PIN unlock is turned off. Unlock with your master password; you can set a PIN again under Settings.');
  }
}
export class QuickUnavailable extends Error {}

const ad = (r: Pick<QuickRecord, 'email' | 'userId'>) => `passlatch/v2/ext-quick/pin/${r.userId}/${r.email}`;

async function readAll(): Promise<Record<string, QuickRecord>> {
  return ((await ext.storage.session.get(QUICK_KEY))[QUICK_KEY] ?? {}) as Record<string, QuickRecord>;
}

export async function readRecord(email: string): Promise<QuickRecord | undefined> {
  const r = (await readAll().catch(() => ({}) as Record<string, QuickRecord>))[email];
  return r?.v === 2 ? r : undefined;
}

async function writeRecord(r: QuickRecord): Promise<void> {
  const all = await readAll();
  if (r.pin) all[r.email] = r;
  else delete all[r.email];
  await ext.storage.session.set({ [QUICK_KEY]: all });
}

export function stateOf(r: QuickRecord | undefined): QuickState {
  return { pin: !!r?.pin };
}

const bundle = (k: Unwrapped) => concat(k.vaultKey, k.secretKey);
function unbundle(b: Uint8Array): Unwrapped {
  if (b.length !== VAULT_KEY_BYTES + SECRET_KEY_BYTES) throw new QuickUnavailable('bad quick-unlock data');
  return { vaultKey: b.slice(0, VAULT_KEY_BYTES), secretKey: b.slice(VAULT_KEY_BYTES) };
}

function base(email: string, userId: string, r: QuickRecord | undefined): QuickRecord {
  // A record for another account under the same email (deleted and made
  // again) is useless: start over.
  return r && r.userId === userId ? { ...r } : { v: 2, email, userId };
}

// ---- PIN ---------------------------------------------------------------

async function pinKey(pin: string, salt: Uint8Array, p: { memory: number; iterations: number }): Promise<Uint8Array> {
  const raw = await slow({ op: 'argon2id', password: pin, kdf: { algorithm: 'argon2id', parallelism: 1, memory: p.memory, iterations: p.iterations, salt: toBase64(salt) } });
  const k = hkdf(sha256, raw, salt, utf8('passlatch/v1/ext-quick/pin-key'), 32);
  wipe(raw);
  return k;
}

export function pinProblem(pin: string): string | null {
  if (pin.length < MIN_PIN_LENGTH) return `Use at least ${MIN_PIN_LENGTH} characters.`;
  if (/^(\d)\1+$/.test(pin) || '0123456789012345'.includes(pin) || '9876543210987654'.includes(pin)) return 'That PIN is too easy to guess.';
  return null;
}

export async function setupPin(email: string, userId: string, pin: string, keys: Unwrapped): Promise<void> {
  const problem = pinProblem(pin);
  if (problem) throw new Error(problem);
  const r = base(email, userId, await readRecord(email));
  const salt = randomBytes(16);
  const k = await pinKey(pin, salt, PIN_KDF);
  const b = bundle(keys);
  const sealed = sealPacked(k, b, ad(r));
  wipe(k, b);
  r.pin = { salt: toBase64(salt), ...PIN_KDF, sealed: toBase64(sealed), tries: 0 };
  await writeRecord(r);
}

export async function unlockWithPin(email: string, pin: string): Promise<Unwrapped> {
  const r = await readRecord(email);
  if (!r?.pin) throw new QuickUnavailable('PIN unlock is not set up.');
  const p = r.pin;
  // Count the try before checking it, so closing the popup mid-check cannot
  // give unlimited tries.
  p.tries += 1;
  await writeRecord(r);
  let k: Uint8Array | null = null;
  try {
    k = await pinKey(pin, fromBase64(p.salt), p);
    const out = unbundle(openPacked(k, fromBase64(p.sealed), ad(r)));
    p.tries = 0;
    await writeRecord(r);
    return out;
  } catch (err) {
    if (err instanceof QuickUnavailable) throw err;
    if (p.tries >= MAX_PIN_TRIES) {
      delete r.pin;
      await writeRecord(r);
      throw new PinErased();
    }
    throw new WrongPin(MAX_PIN_TRIES - p.tries);
  } finally {
    wipe(k);
  }
}

// ---- turning off -------------------------------------------------------

export async function removePin(email: string): Promise<void> {
  const r = await readRecord(email);
  if (!r) return;
  delete r.pin;
  await writeRecord(r);
}

/** Sign-out: forget the PIN. */
export async function forgetQuick(email: string): Promise<void> {
  await writeRecord({ v: 2, email, userId: '' }).catch(() => undefined);
}

