// Key derivation: wrappingKey = HKDF-SHA256(Argon2id(password, salt) ‖ SecretKey).
// Argon2id runs in a Web Worker in the browser (see kdf-client.ts); this
// module is the computation itself, used by the worker and by tests.
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, fromBase64, toBase64, randomBytes, utf8, wipe } from './bytes';
import { sodium } from './sodium';

export interface KdfParams {
  algorithm: 'argon2id';
  /** KiB */
  memory: number;
  iterations: number;
  parallelism: number;
  /** base64, 16 bytes */
  salt: string;
}

/** 64 MiB, 3 passes, 1 lane. Stored with the account, so it can be raised later. */
export const DEFAULT_KDF = { memory: 65536, iterations: 3, parallelism: 1 } as const;
export const SALT_BYTES = 16;
const WRAPPING_INFO = utf8('passlatch/v1/wrapping-key');

export function newKdfParams(base: Partial<Omit<KdfParams, 'salt' | 'algorithm'>> = {}): KdfParams {
  return { algorithm: 'argon2id', ...DEFAULT_KDF, ...base, salt: toBase64(randomBytes(SALT_BYTES)) };
}

export function validateKdf(p: KdfParams): void {
  if (p.algorithm !== 'argon2id') throw new Error('unsupported KDF');
  if (p.parallelism !== 1) throw new Error('only parallelism 1 is supported');
  if (p.memory < 19456 || p.memory > 4194304 || p.iterations < 1 || p.iterations > 100) throw new Error('KDF parameters out of range');
  if (fromBase64(p.salt).length !== SALT_BYTES) throw new Error('bad KDF salt');
}

export function argon2id(password: Uint8Array, salt: Uint8Array, p: Pick<KdfParams, 'memory' | 'iterations'>, length = 32): Uint8Array {
  const s = sodium();
  return s.crypto_pwhash(length, password, salt, p.iterations, p.memory * 1024, s.crypto_pwhash_ALG_ARGON2ID13);
}

/** Normalise the master password the same way on every device. */
export const passwordBytes = (password: string): Uint8Array => utf8(password.normalize('NFKC'));

export function deriveWrappingKey(password: string, secretKey: Uint8Array, p: KdfParams): Uint8Array {
  validateKdf(p);
  const pw = passwordBytes(password);
  const salt = fromBase64(p.salt);
  const stretched = argon2id(pw, salt, p);
  const ikm = concat(stretched, secretKey);
  try {
    return hkdf(sha256, ikm, salt, WRAPPING_INFO, 32);
  } finally {
    wipe(pw, stretched, ikm);
  }
}
