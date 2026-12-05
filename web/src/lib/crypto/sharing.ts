// Sharing an item key with another user: X-Wing (ML-KEM-768 + X25519,
// draft-connolly-cfrg-xwing-kem) encapsulates a shared secret to the
// recipient's KEM public key, HKDF turns it into a one-time key, and that
// key seals the item key with the item ID as associated data.
//   0x02 ‖ kemCiphertext(1120) ‖ nonce(24) ‖ sealed item key(48)
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { openPacked, sealPacked, DecryptError } from './aead';
import { concat, utf8, wipe } from './bytes';
import { itemKeyAD, unwrapOwnItemKey, WRAP_OWN, WRAP_SHARED, type PrivateKeys, type PublicKeys } from './keys';

const KEM_CT = 1120;
const INFO = utf8('passlatch/v1/share');

function shareKey(sharedSecret: Uint8Array, kemCt: Uint8Array, recipientKem: Uint8Array): Uint8Array {
  // X-Wing already binds its ciphertext and keys; the HKDF adds our domain
  // separation and pins the recipient.
  return hkdf(sha256, sharedSecret, sha256(concat(kemCt, recipientKem)), INFO, 32);
}

export function sealItemKeyFor(recipient: PublicKeys, itemKey: Uint8Array, itemId: string): Uint8Array {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(recipient.kem);
  const k = shareKey(sharedSecret, cipherText, recipient.kem);
  try {
    return concat(new Uint8Array([WRAP_SHARED]), cipherText, sealPacked(k, itemKey, itemKeyAD(itemId)));
  } finally {
    wipe(sharedSecret, k);
  }
}

export function openSharedItemKey(priv: PrivateKeys, wrapped: Uint8Array, itemId: string): Uint8Array {
  if (wrapped[0] !== WRAP_SHARED || wrapped.length < 1 + KEM_CT + 24 + 16) throw new DecryptError();
  const ct = wrapped.subarray(1, 1 + KEM_CT);
  const { publicKey, secretKey } = ml_kem768_x25519.keygen(priv.kemSeed);
  const ss = ml_kem768_x25519.decapsulate(ct, secretKey);
  const k = shareKey(ss, ct, publicKey);
  try {
    return openPacked(k, wrapped.subarray(1 + KEM_CT), itemKeyAD(itemId));
  } finally {
    wipe(ss, k, secretKey);
  }
}

/** Unwrap an item key whichever way it was wrapped for us. */
export function unwrapItemKey(vaultKey: Uint8Array, priv: PrivateKeys | null, wrapped: Uint8Array, itemId: string): Uint8Array {
  if (wrapped[0] === WRAP_OWN) return unwrapOwnItemKey(vaultKey, wrapped, itemId);
  if (wrapped[0] === WRAP_SHARED && priv) return openSharedItemKey(priv, wrapped, itemId);
  throw new DecryptError('unknown item key format');
}
