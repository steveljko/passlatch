// XChaCha20-Poly1305 (IETF) from libsodium. Every use passes associated
// data that names what the ciphertext is, so a blob cannot be moved to
// another purpose, item or version.
import { concat, randomBytes, utf8 } from './bytes';
import { sodium } from './sodium';

export const KEY_BYTES = 32;
export const NONCE_BYTES = 24;
export const TAG_BYTES = 16;

export class DecryptError extends Error {
  constructor(message = 'decryption failed') {
    super(message);
    this.name = 'DecryptError';
  }
}

const adBytes = (ad: string | Uint8Array): Uint8Array => (typeof ad === 'string' ? utf8(ad) : ad);

export function seal(key: Uint8Array, plaintext: Uint8Array, ad: string | Uint8Array): { nonce: Uint8Array; ciphertext: Uint8Array } {
  if (key.length !== KEY_BYTES) throw new Error('bad key length');
  const nonce = randomBytes(NONCE_BYTES);
  const ciphertext = sodium().crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, adBytes(ad), null, nonce, key);
  return { nonce, ciphertext };
}

export function open(key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, ad: string | Uint8Array): Uint8Array {
  if (key.length !== KEY_BYTES || nonce.length !== NONCE_BYTES || ciphertext.length < TAG_BYTES) throw new DecryptError();
  try {
    return sodium().crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, adBytes(ad), nonce, key);
  } catch {
    throw new DecryptError();
  }
}

/** seal, returning nonce ‖ ciphertext. */
export function sealPacked(key: Uint8Array, plaintext: Uint8Array, ad: string | Uint8Array): Uint8Array {
  const { nonce, ciphertext } = seal(key, plaintext, ad);
  return concat(nonce, ciphertext);
}

export function openPacked(key: Uint8Array, packed: Uint8Array, ad: string | Uint8Array): Uint8Array {
  if (packed.length < NONCE_BYTES + TAG_BYTES) throw new DecryptError();
  return open(key, packed.subarray(0, NONCE_BYTES), packed.subarray(NONCE_BYTES), ad);
}
