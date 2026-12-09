// Sharing an item key with another user: X-Wing (ML-KEM-768 + X25519,
// draft-connolly-cfrg-xwing-kem) encapsulates a shared secret to the
// recipient's KEM public key, HKDF turns it into a one-time key, and that
// key seals the item key with the item ID as associated data.
//
// Anyone can encapsulate to a public key, so the sender signs the result
// with their Ed25519 key. The signature covers the item ID, the sender's
// email, the recipient's KEM key and the wrapped key, so a recipient can
// tell who shared an item with them, and nobody (another user, or the
// server) can put an item in their vault in someone else's name.
//
//   0x03 ‖ emailLen(2) ‖ senderEmail ‖ kemCiphertext(1120) ‖ nonce(24) ‖ sealed item key(48) ‖ signature(64)
//
// 0x02 is the earlier, unsigned form (0x02 ‖ kemCiphertext ‖ nonce ‖ sealed
// item key): still opened, but its sender cannot be confirmed.
import { ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { openPacked, sealPacked, DecryptError } from './aead';
import { concat, fromUtf8, utf8, wipe } from './bytes';
import { itemKeyAD, unwrapOwnItemKey, WRAP_OWN, WRAP_SHARED, WRAP_SIGNED, type PrivateKeys, type PublicKeys } from './keys';

const KEM_CT = 1120;
const SEALED = 24 + 32 + 16;
const SIG = 64;
const MAX_EMAIL = 254;
const INFO = utf8('passlatch/v1/share');
const SIG_LABEL = utf8('passlatch/v1/share-signature');

function shareKey(sharedSecret: Uint8Array, kemCt: Uint8Array, recipientKem: Uint8Array): Uint8Array {
  // X-Wing already binds its ciphertext and keys; the HKDF adds our domain
  // separation and pins the recipient.
  return hkdf(sha256, sharedSecret, sha256(concat(kemCt, recipientKem)), INFO, 32);
}

function lenPrefixed(b: Uint8Array): Uint8Array {
  const n = new Uint8Array(4);
  new DataView(n.buffer).setUint32(0, b.length);
  return concat(n, b);
}

const signedMessage = (itemId: string, email: Uint8Array, recipientKem: Uint8Array, body: Uint8Array): Uint8Array =>
  concat(SIG_LABEL, lenPrefixed(utf8(itemId)), lenPrefixed(email), lenPrefixed(recipientKem), lenPrefixed(body));

/** Who shares: their (normalised) email and their private keys. */
export interface ShareSender {
  email: string;
  priv: PrivateKeys;
}

export function sealItemKeyFor(sender: ShareSender, recipient: PublicKeys, itemKey: Uint8Array, itemId: string): Uint8Array {
  const email = utf8(sender.email.trim().toLowerCase());
  if (!email.length || email.length > MAX_EMAIL) throw new Error('bad sender email');
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(recipient.kem);
  const k = shareKey(sharedSecret, cipherText, recipient.kem);
  try {
    const body = concat(cipherText, sealPacked(k, itemKey, itemKeyAD(itemId)));
    const sig = ed25519.sign(signedMessage(itemId, email, recipient.kem, body), sender.priv.sigSeed);
    const len = new Uint8Array([email.length >> 8, email.length & 0xff]);
    return concat(new Uint8Array([WRAP_SIGNED]), len, email, body, sig);
  } finally {
    wipe(sharedSecret, k);
  }
}

/** A shared item key taken apart: the KEM ciphertext and sealed key, and for
 *  the signed form the sender's email and signature. */
export type SharedWrap = { signed: false; body: Uint8Array } | { signed: true; email: string; emailBytes: Uint8Array; body: Uint8Array; sig: Uint8Array };

export function parseSharedWrap(wrapped: Uint8Array): SharedWrap {
  if (wrapped[0] === WRAP_SHARED) {
    if (wrapped.length !== 1 + KEM_CT + SEALED) throw new DecryptError();
    return { signed: false, body: wrapped.subarray(1) };
  }
  if (wrapped[0] === WRAP_SIGNED && wrapped.length > 3) {
    const n = (wrapped[1]! << 8) | wrapped[2]!;
    if (n < 1 || n > MAX_EMAIL || wrapped.length !== 3 + n + KEM_CT + SEALED + SIG) throw new DecryptError();
    const emailBytes = wrapped.subarray(3, 3 + n);
    const body = wrapped.subarray(3 + n, 3 + n + KEM_CT + SEALED);
    return { signed: true, email: fromUtf8(emailBytes), emailBytes, body, sig: wrapped.subarray(3 + n + KEM_CT + SEALED) };
  }
  throw new DecryptError();
}

export function openSharedItemKey(priv: PrivateKeys, wrapped: Uint8Array, itemId: string): Uint8Array {
  const { body } = parseSharedWrap(wrapped);
  const ct = body.subarray(0, KEM_CT);
  const { publicKey, secretKey } = ml_kem768_x25519.keygen(priv.kemSeed);
  const ss = ml_kem768_x25519.decapsulate(ct, secretKey);
  const k = shareKey(ss, ct, publicKey);
  try {
    return openPacked(k, body.subarray(KEM_CT), itemKeyAD(itemId));
  } finally {
    wipe(ss, k, secretKey);
  }
}

/**
 * Whether a signed wrap was made for this item and for us (myKem) by the
 * holder of senderSig, the signing key of the email inside it.
 */
export function verifySharedWrap(w: SharedWrap, itemId: string, myKem: Uint8Array, senderSig: Uint8Array): boolean {
  if (!w.signed) return false;
  try {
    return ed25519.verify(w.sig, signedMessage(itemId, w.emailBytes, myKem, w.body), senderSig);
  } catch {
    return false;
  }
}

/** Unwrap an item key whichever way it was wrapped for us. */
export function unwrapItemKey(vaultKey: Uint8Array, priv: PrivateKeys | null, wrapped: Uint8Array, itemId: string): Uint8Array {
  if (wrapped[0] === WRAP_OWN) return unwrapOwnItemKey(vaultKey, wrapped, itemId);
  if ((wrapped[0] === WRAP_SHARED || wrapped[0] === WRAP_SIGNED) && priv) return openSharedItemKey(priv, wrapped, itemId);
  throw new DecryptError('unknown item key format');
}
