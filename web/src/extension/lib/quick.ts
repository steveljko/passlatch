// Quick unlock for the extension: Touch ID or a PIN instead of the master
// password, after the extension has been signed in once.
//
// Both wrap the vault key and the Secret Key on this browser:
//   - Touch ID: a WebAuthn credential the extension makes for itself (not the
//     server's passkey). Its PRF output, released only after Touch ID or the
//     device password, is the wrapping key, so nothing stored here opens it.
//   - PIN: Argon2id of the PIN seals the keys; that is sealed again with a
//     non-extractable WebCrypto key kept next to it. Five wrong PINs erase it.
//
// Neither replaces the server sign-in (OPAQUE needs the master password), so
// quick unlock works only while the server session lasts, and the master
// password is asked again after MASTER_PASSWORD_EVERY_DAYS.
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { openPacked, sealPacked } from '../../lib/crypto/aead';
import { concat, fromBase64url, randomBytes, toBase64, toBase64url, utf8, wipe } from '../../lib/crypto/bytes';
import { getMeta, setMeta } from '../../lib/crypto/device';
import { slow } from '../../lib/crypto/slow';
import { ext } from './browser';

export const MASTER_PASSWORD_EVERY_DAYS = 14;
export const MAX_PIN_TRIES = 5;
export const MIN_PIN_LENGTH = 6;
/** Argon2id for the PIN: 64 MiB, 3 passes, as for the master password. */
const PIN_KDF = { memory: 65536, iterations: 3 } as const;
const VAULT_KEY_BYTES = 32;
const SECRET_KEY_BYTES = 16;

interface TouchIdWrap {
  credentialId: string; // base64url
  prfInput: Uint8Array; // 32 random bytes, the PRF's input
  packed: Uint8Array;
}

interface PinWrap {
  salt: Uint8Array;
  memory: number;
  iterations: number;
  device: CryptoKey; // non-extractable AES-GCM
  iv: Uint8Array;
  ct: Uint8Array;
  tries: number;
}

export interface QuickRecord {
  v: 1;
  email: string;
  userId: string;
  /** When the master password was last entered in the extension. */
  passwordAt: number;
  touchId?: TouchIdWrap;
  pin?: PinWrap;
}

export interface QuickState {
  touchId: boolean;
  pin: boolean;
  /** The master password is due: quick unlock is paused until it is entered. */
  due: boolean;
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

const metaKey = (email: string) => 'quick:' + email;
const ad = (r: Pick<QuickRecord, 'email' | 'userId'>, method: 'touchid' | 'pin') => `passlatch/v1/ext-quick/${method}/${r.userId}/${r.email}`;
const DAY = 86_400_000;

export const readRecord = (email: string) => getMeta<QuickRecord>(metaKey(email)).catch(() => undefined);

async function writeRecord(r: QuickRecord): Promise<void> {
  if (!r.touchId && !r.pin) {
    await setMeta(metaKey(r.email), undefined);
  } else {
    await setMeta(metaKey(r.email), r);
  }
  await syncFlag(r.email, !!(r.touchId || r.pin));
}

/**
 * A plain flag in storage.local, read by the background script: while one
 * is set it keeps the server session alive while locked, or quick unlock
 * would stop working once the session idles out.
 */
async function syncFlag(email: string, on: boolean): Promise<void> {
  const cur = ((await ext.storage.local.get('quickUnlock')).quickUnlock ?? {}) as Record<string, true>;
  if (on) cur[email] = true;
  else delete cur[email];
  await ext.storage.local.set({ quickUnlock: cur });
}

export function stateOf(r: QuickRecord | undefined, now = Date.now()): QuickState {
  return {
    touchId: !!r?.touchId,
    pin: !!r?.pin,
    due: !!r && now - r.passwordAt > MASTER_PASSWORD_EVERY_DAYS * DAY,
  };
}

const bundle = (k: Unwrapped) => concat(k.vaultKey, k.secretKey);
function unbundle(b: Uint8Array): Unwrapped {
  if (b.length !== VAULT_KEY_BYTES + SECRET_KEY_BYTES) throw new QuickUnavailable('bad quick-unlock data');
  return { vaultKey: b.slice(0, VAULT_KEY_BYTES), secretKey: b.slice(VAULT_KEY_BYTES) };
}

/** The master password was just entered: restart the 14-day clock. */
export async function notePassword(email: string): Promise<void> {
  const r = await readRecord(email);
  if (r) await writeRecord({ ...r, passwordAt: Date.now() });
}

function base(email: string, userId: string, r: QuickRecord | undefined): QuickRecord {
  // A record for another account under the same email (deleted and made
  // again) is useless: start over.
  return r && r.userId === userId ? { ...r, passwordAt: Date.now() } : { v: 1, email, userId, passwordAt: Date.now() };
}

// ---- Touch ID ----------------------------------------------------------

const touchKey = (prf: Uint8Array) => hkdf(sha256, prf, undefined, utf8('passlatch/v1/ext-quick/touchid-key'), 32);
const ab = (b: Uint8Array) => b.slice().buffer as ArrayBuffer;

function prfFirst(cred: PublicKeyCredential): Uint8Array | null {
  const r = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer | Uint8Array } } };
  const f = r.prf?.results?.first;
  return f ? new Uint8Array(f instanceof Uint8Array ? f : new Uint8Array(f)) : null;
}

async function touchIdPrf(credentialId: string, prfInput: Uint8Array): Promise<Uint8Array> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: ab(randomBytes(32)),
      allowCredentials: [{ type: 'public-key', id: ab(fromBase64url(credentialId)) }],
      userVerification: 'required',
      timeout: 60_000,
      extensions: { prf: { eval: { first: ab(prfInput) } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  const prf = cred && prfFirst(cred);
  if (!prf) throw new QuickUnavailable('Touch ID did not unlock the keys.');
  return prf;
}

/** Which authenticator made a credential and whether it offered the PRF, for the error message. */
function describeCredential(cred: PublicKeyCredential, prfEnabled: boolean): string {
  const r = cred.response as AuthenticatorAttestationResponse;
  let aaguid = 'unknown';
  try {
    const d = new Uint8Array(r.getAuthenticatorData());
    aaguid = Array.from(d.subarray(37, 53), (b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    /* older browsers */
  }
  const known: Record<string, string> = {
    fbfc3007154e4ecc8c0b6e020557d7bd: 'iCloud Keychain',
    ea9b8d664d011d213ce4b6b48cb575d4: 'Google Password Manager',
    adce000235bcc60a648b0b25f1f05503: 'Chrome profile on Mac',
    '00000000000000000000000000000000': 'unnamed',
  };
  const transports = typeof r.getTransports === 'function' ? r.getTransports().join(',') : '?';
  return `saved by ${known[aaguid] ?? aaguid}, attachment ${cred.authenticatorAttachment ?? '?'}, transports ${transports || 'none'}, PRF ${prfEnabled ? 'enabled but no output' : 'not offered'}`;
}

export const TOUCH_ID_UNSUPPORTED =
  'This browser cannot use Touch ID for the extension (it needs a platform passkey with the PRF extension, which Chrome on macOS has). Use a PIN instead.';

/** Make the extension's own Touch ID credential and wrap the keys with it. Run in an extension tab or window. */
export async function setupTouchId(email: string, userId: string, keys: Unwrapped): Promise<void> {
  if (typeof PublicKeyCredential === 'undefined' || !(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().catch(() => false))) {
    throw new QuickUnavailable(TOUCH_ID_UNSUPPORTED + ' (Details: the browser reports no built-in authenticator.)');
  }
  const prfInput = randomBytes(32);
  let cred: PublicKeyCredential | null;
  try {
    cred = (await navigator.credentials.create({
      publicKey: {
        rp: { name: 'passlatch extension' },
        user: { id: ab(randomBytes(16)), name: email, displayName: `${email} (passlatch extension)` },
        challenge: ab(randomBytes(32)),
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
        timeout: 60_000,
        extensions: { prf: { eval: { first: ab(prfInput) } } } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential | null;
  } catch (err) {
    if (err instanceof DOMException && err.name === 'NotAllowedError') throw new QuickUnavailable('Touch ID was cancelled.');
    if (err instanceof DOMException && (err.name === 'SecurityError' || err.name === 'NotSupportedError')) {
      throw new QuickUnavailable(`${TOUCH_ID_UNSUPPORTED} (Details: the browser refused: ${err.name}: ${err.message})`);
    }
    throw err;
  }
  if (!cred) throw new QuickUnavailable('Touch ID was cancelled.');
  const credentialId = toBase64url(new Uint8Array(cred.rawId));
  const ext = cred.getClientExtensionResults() as { prf?: { enabled?: boolean } };
  // Some authenticators evaluate the PRF only on sign-in, not on creation.
  let prf = prfFirst(cred);
  if (!prf && ext.prf?.enabled) prf = await touchIdPrf(credentialId, prfInput);
  if (!prf) throw new QuickUnavailable(`${TOUCH_ID_UNSUPPORTED} (Details: ${describeCredential(cred, !!ext.prf?.enabled)})`);
  const r = base(email, userId, await readRecord(email));
  const k = touchKey(prf);
  const b = bundle(keys);
  try {
    r.touchId = { credentialId, prfInput, packed: sealPacked(k, b, ad(r, 'touchid')) };
  } finally {
    wipe(prf, k, b);
  }
  await writeRecord(r);
}

/** Ask for Touch ID and unwrap the keys. Run in an extension tab or window. */
export async function unlockWithTouchId(email: string): Promise<Unwrapped> {
  const r = await readRecord(email);
  if (!r?.touchId) throw new QuickUnavailable('Touch ID unlock is not set up.');
  if (stateOf(r).due) throw new QuickUnavailable('Enter your master password: it is asked every 14 days.');
  let prf: Uint8Array;
  try {
    prf = await touchIdPrf(r.touchId.credentialId, r.touchId.prfInput);
  } catch (err) {
    if (err instanceof DOMException && err.name === 'NotAllowedError') throw new QuickUnavailable('Touch ID was cancelled or did not match.');
    throw err;
  }
  const k = touchKey(prf);
  try {
    return unbundle(openPacked(k, r.touchId.packed, ad(r, 'touchid')));
  } catch {
    throw new QuickUnavailable('Touch ID unlock no longer works on this browser. Unlock with your master password and set it up again.');
  } finally {
    wipe(prf, k);
  }
}

// ---- PIN ---------------------------------------------------------------

const pinAd = (r: QuickRecord) => utf8(ad(r, 'pin')) as BufferSource;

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
  const inner = sealPacked(k, b, ad(r, 'pin'));
  wipe(k, b);
  const device = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: pinAd(r) }, device, inner as BufferSource));
  r.pin = { salt, ...PIN_KDF, device, iv, ct, tries: 0 };
  await writeRecord(r);
}

export async function unlockWithPin(email: string, pin: string): Promise<Unwrapped> {
  const r = await readRecord(email);
  if (!r?.pin) throw new QuickUnavailable('PIN unlock is not set up.');
  if (stateOf(r).due) throw new QuickUnavailable('Enter your master password: it is asked every 14 days.');
  const p = r.pin;
  // Count the try before checking it, so closing the popup mid-check cannot
  // give unlimited tries.
  p.tries += 1;
  await writeRecord(r);
  let inner: Uint8Array | null = null;
  let k: Uint8Array | null = null;
  try {
    inner = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: p.iv as BufferSource, additionalData: pinAd(r) }, p.device, p.ct as BufferSource));
    k = await pinKey(pin, p.salt, p);
    const out = unbundle(openPacked(k, inner, ad(r, 'pin')));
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
    wipe(inner, k);
  }
}

// ---- turning off -------------------------------------------------------

export async function removeMethod(email: string, method: 'touchId' | 'pin'): Promise<void> {
  const r = await readRecord(email);
  if (!r) return;
  delete r[method];
  await writeRecord(r);
}

/** Sign-out: forget both. */
export async function forgetQuick(email: string): Promise<void> {
  await setMeta(metaKey(email), undefined).catch(() => undefined);
  await syncFlag(email, false).catch(() => undefined);
}
