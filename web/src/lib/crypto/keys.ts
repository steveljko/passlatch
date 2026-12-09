// Account keys. Sign-up generates:
//   - a 256-bit vault key, wrapped by the wrapping key (kdf.ts);
//   - an X-Wing key pair (ML-KEM-768 + X25519 hybrid KEM) for sharing;
//   - an Ed25519 key pair that signs the public bundle.
// The private seeds are wrapped by the vault key. The server stores only
// the wrapped forms and the public bundle.
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { openPacked, sealPacked, KEY_BYTES } from './aead';
import { concat, randomBytes, utf8, wipe } from './bytes';

const AD_VAULT_KEY = 'passlatch/v1/vault-key';
const AD_PRIVATE = 'passlatch/v1/private-keys';
const AD_ITEM_KEY = 'passlatch/v1/item-key/';
const BUNDLE_VERSION = 1;
const KEM_SEED = 32;
const SIG_SEED = 32;
export const KEM_PUBLIC_BYTES = 1216; // ML-KEM-768 (1184) + X25519 (32)
const SIG_PUBLIC = 32;
const SIG_BYTES = 64;
const BUNDLE_LABEL = utf8('passlatch/v1/public-bundle');

export const generateVaultKey = (): Uint8Array => randomBytes(KEY_BYTES);
export const generateItemKey = (): Uint8Array => randomBytes(KEY_BYTES);

export const wrapVaultKey = (wrappingKey: Uint8Array, vaultKey: Uint8Array): Uint8Array => sealPacked(wrappingKey, vaultKey, AD_VAULT_KEY);
export const unwrapVaultKey = (wrappingKey: Uint8Array, wrapped: Uint8Array): Uint8Array => openPacked(wrappingKey, wrapped, AD_VAULT_KEY);

export interface PrivateKeys {
  kemSeed: Uint8Array;
  sigSeed: Uint8Array;
}

export interface PublicKeys {
  kem: Uint8Array;
  sig: Uint8Array;
}

export function generateAccountKeys(): { priv: PrivateKeys; pub: PublicKeys } {
  const priv = { kemSeed: randomBytes(KEM_SEED), sigSeed: randomBytes(SIG_SEED) };
  return { priv, pub: publicKeysOf(priv) };
}

export function publicKeysOf(priv: PrivateKeys): PublicKeys {
  const { publicKey } = ml_kem768_x25519.keygen(priv.kemSeed);
  return { kem: publicKey, sig: ed25519.getPublicKey(priv.sigSeed) };
}

/** version(1) ‖ kemPublic(1216) ‖ sigPublic(32) ‖ signature(64) over label ‖ the first three. */
export function encodePublicBundle(priv: PrivateKeys): Uint8Array {
  const pub = publicKeysOf(priv);
  const body = concat(new Uint8Array([BUNDLE_VERSION]), pub.kem, pub.sig);
  const sig = ed25519.sign(concat(BUNDLE_LABEL, body), priv.sigSeed);
  return concat(body, sig);
}

export function decodePublicBundle(bundle: Uint8Array): PublicKeys {
  const bodyLen = 1 + KEM_PUBLIC_BYTES + SIG_PUBLIC;
  if (bundle.length !== bodyLen + SIG_BYTES || bundle[0] !== BUNDLE_VERSION) throw new Error('unsupported public key bundle');
  const body = bundle.subarray(0, bodyLen);
  const kem = bundle.slice(1, 1 + KEM_PUBLIC_BYTES);
  const sig = bundle.slice(1 + KEM_PUBLIC_BYTES, bodyLen);
  if (!ed25519.verify(bundle.subarray(bodyLen), concat(BUNDLE_LABEL, body), sig)) throw new Error('public key bundle signature is invalid');
  return { kem, sig };
}

export function wrapPrivateKeys(vaultKey: Uint8Array, priv: PrivateKeys): Uint8Array {
  const plain = concat(new Uint8Array([BUNDLE_VERSION]), priv.kemSeed, priv.sigSeed);
  try {
    return sealPacked(vaultKey, plain, AD_PRIVATE);
  } finally {
    wipe(plain);
  }
}

export function unwrapPrivateKeys(vaultKey: Uint8Array, wrapped: Uint8Array): PrivateKeys {
  const plain = openPacked(vaultKey, wrapped, AD_PRIVATE);
  try {
    if (plain.length !== 1 + KEM_SEED + SIG_SEED || plain[0] !== BUNDLE_VERSION) throw new Error('unsupported private keys');
    return { kemSeed: plain.slice(1, 1 + KEM_SEED), sigSeed: plain.slice(1 + KEM_SEED) };
  } finally {
    wipe(plain);
  }
}

/** Item keys wrapped for their owner: 0x01 ‖ nonce ‖ ciphertext. */
export const WRAP_OWN = 0x01;
/** Item keys wrapped for another user with X-Wing, unsigned (older): 0x02 ‖ … (sharing.ts). */
export const WRAP_SHARED = 0x02;
/** Item keys wrapped for another user with X-Wing and signed by the sender: 0x03 ‖ … (sharing.ts). */
export const WRAP_SIGNED = 0x03;

export const itemKeyAD = (itemId: string): Uint8Array => utf8(AD_ITEM_KEY + itemId);

export function wrapItemKey(vaultKey: Uint8Array, itemKey: Uint8Array, itemId: string): Uint8Array {
  return concat(new Uint8Array([WRAP_OWN]), sealPacked(vaultKey, itemKey, itemKeyAD(itemId)));
}

export function unwrapOwnItemKey(vaultKey: Uint8Array, wrapped: Uint8Array, itemId: string): Uint8Array {
  if (wrapped[0] !== WRAP_OWN) throw new Error('not an own item key');
  return openPacked(vaultKey, wrapped.subarray(1), itemKeyAD(itemId));
}
