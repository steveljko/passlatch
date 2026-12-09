// Secret Key storage on this device. After the first sign-in the Secret Key
// is kept in IndexedDB, encrypted with AES-GCM under either
//   - a non-extractable WebCrypto key stored next to it (the browser keeps
//     the key bytes; script can use but never read them), or
//   - a key derived from a passkey's WebAuthn PRF output, so it only opens
//     with that passkey.
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { openDb, run } from '../idb';
import { utf8, wipe } from './bytes';

const DB = 'passlatch-device';
const KEYS = 'secret-keys';
const META = 'meta';

type Common = { email: string; iv: Uint8Array; ct: Uint8Array };
export type StoredSecretKey = (Common & { kind: 'device'; key: CryptoKey }) | (Common & { kind: 'prf'; credentialId: string });

let dbp: Promise<IDBDatabase> | null = null;
const db = () =>
  (dbp ??= openDb(DB, 1, (d) => {
    d.createObjectStore(KEYS, { keyPath: 'email' });
    d.createObjectStore(META);
  }));

/** Fixed PRF input: every passlatch passkey evaluates the PRF on this. */
export const PRF_SALT = sha256(utf8('passlatch/v1/prf-salt'));

/**
 * Keys from a passkey's PRF output, one per purpose: 'secret-key' protects
 * this device's copy of the Secret Key, 'vault-key' and 'server-secret-key'
 * wrap the copies the server keeps for passkey unlock and sign-in.
 */
export function prfDerive(prfOutput: Uint8Array, purpose: 'secret-key' | 'vault-key' | 'server-secret-key'): Uint8Array {
  return hkdf(sha256, prfOutput, undefined, utf8('passlatch/v1/prf/' + purpose), 32);
}

const ad = (email: string) => utf8('passlatch/v1/device-secret-key/' + email) as BufferSource;

async function aesKeyFrom(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function encrypt(key: CryptoKey, email: string, secretKey: Uint8Array) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad(email) }, key, secretKey as BufferSource));
  return { iv, ct };
}

async function decrypt(key: CryptoKey, rec: StoredSecretKey): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv as BufferSource, additionalData: ad(rec.email) }, key, rec.ct as BufferSource));
}

export async function storeWithDeviceKey(email: string, secretKey: Uint8Array): Promise<void> {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const rec: StoredSecretKey = { email, kind: 'device', key, ...(await encrypt(key, email, secretKey)) };
  await run(await db(), KEYS, 'readwrite', (t) => t.objectStore(KEYS).put(rec));
}

export async function storeWithPrf(email: string, secretKey: Uint8Array, prfOutput: Uint8Array, credentialId: string): Promise<void> {
  const raw = prfDerive(prfOutput, 'secret-key');
  const key = await aesKeyFrom(raw);
  wipe(raw);
  const rec: StoredSecretKey = { email, kind: 'prf', credentialId, ...(await encrypt(key, email, secretKey)) };
  await run(await db(), KEYS, 'readwrite', (t) => t.objectStore(KEYS).put(rec));
}

export async function storedSecretKey(email: string): Promise<StoredSecretKey | undefined> {
  return run<StoredSecretKey | undefined>(await db(), KEYS, 'readonly', (t) => t.objectStore(KEYS).get(email));
}

export async function openWithDeviceKey(rec: StoredSecretKey): Promise<Uint8Array> {
  if (rec.kind !== 'device') throw new Error('stored with a passkey');
  return decrypt(rec.key, rec);
}

export async function openWithPrf(rec: StoredSecretKey, prfOutput: Uint8Array): Promise<Uint8Array> {
  const raw = prfDerive(prfOutput, 'secret-key');
  const key = await aesKeyFrom(raw);
  wipe(raw);
  return decrypt(key, rec);
}

export async function forgetSecretKey(email: string): Promise<void> {
  await run(await db(), KEYS, 'readwrite', (t) => t.objectStore(KEYS).delete(email));
}

export async function getMeta<T>(key: string): Promise<T | undefined> {
  return run<T | undefined>(await db(), META, 'readonly', (t) => t.objectStore(META).get(key));
}

/** Delete every meta entry whose key starts with prefix. */
export async function deleteMetaPrefix(prefix: string): Promise<void> {
  await run(await db(), META, 'readwrite', (t) => t.objectStore(META).delete(IDBKeyRange.bound(prefix, prefix + '￿')));
}

export async function setMeta(key: string, value: unknown): Promise<void> {
  await run<unknown>(await db(), META, 'readwrite', (t) => {
    if (value === undefined) t.objectStore(META).delete(key);
    else t.objectStore(META).put(value, key);
  });
}
