import { argon2id as nobleArgon2id } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { describe, expect, it } from 'vitest';
import { DecryptError, open, openPacked, seal, sealPacked } from './aead';
import { concat, fromBase64, fromHex, hex, randomBytes, toBase64, utf8 } from './bytes';
import { decryptItem, encryptItem } from './items';
import { argon2id, deriveWrappingKey, newKdfParams, validateKdf } from './kdf';
import {
  decodePublicBundle,
  encodePublicBundle,
  generateAccountKeys,
  generateItemKey,
  generateVaultKey,
  unwrapOwnItemKey,
  unwrapPrivateKeys,
  unwrapVaultKey,
  wrapItemKey,
  wrapPrivateKeys,
  wrapVaultKey,
} from './keys';
import { openSharedItemKey, parseSharedWrap, sealItemKeyFor, unwrapItemKey, verifySharedWrap } from './sharing';
import { sodium } from './sodium';

const flip = (b: Uint8Array, i: number) => {
  const c = b.slice();
  c[i] = c[i]! ^ 0x01;
  return c;
};

describe('aead (XChaCha20-Poly1305)', () => {
  it('matches the draft-irtf-cfrg-xchacha-03 A.3.1 test vector', () => {
    const pt = utf8("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    const ad = fromHex('50515253c0c1c2c3c4c5c6c7');
    const key = fromHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
    const iv = fromHex('404142434445464748494a4b4c4d4e4f5051525354555657');
    const out = sodium().crypto_aead_xchacha20poly1305_ietf_encrypt(pt, ad, null, iv, key);
    expect(hex(out)).toBe(
      'bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452' +
        '2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e' +
        'c0875924c1c7987947deafd8780acf49',
    );
    expect(open(key, iv, out, ad)).toEqual(pt);
  });

  it('round-trips and rejects a changed byte, nonce, key or associated data', () => {
    const key = randomBytes(32);
    const pt = utf8('hello');
    const { nonce, ciphertext } = seal(key, pt, 'ad');
    expect(open(key, nonce, ciphertext, 'ad')).toEqual(pt);
    for (let i = 0; i < ciphertext.length; i++) expect(() => open(key, nonce, flip(ciphertext, i), 'ad')).toThrow(DecryptError);
    expect(() => open(key, flip(nonce, 0), ciphertext, 'ad')).toThrow(DecryptError);
    expect(() => open(flip(key, 3), nonce, ciphertext, 'ad')).toThrow(DecryptError);
    expect(() => open(key, nonce, ciphertext, 'ae')).toThrow(DecryptError);
    const packed = sealPacked(key, pt, 'x');
    expect(openPacked(key, packed, 'x')).toEqual(pt);
    expect(() => openPacked(key, packed.subarray(0, 30), 'x')).toThrow(DecryptError);
  });

  it('uses a fresh nonce every time', () => {
    const key = randomBytes(32);
    expect(hex(seal(key, utf8('a'), '').nonce)).not.toBe(hex(seal(key, utf8('a'), '').nonce));
  });
});

describe('kdf', () => {
  const salt = fromHex('0102030405060708090a0b0c0d0e0f10');

  it('Argon2id agrees with an independent implementation (@noble/hashes)', () => {
    const pw = utf8('correct horse battery staple');
    const p = { memory: 19456, iterations: 2 };
    const ours = argon2id(pw, salt, p);
    const theirs = nobleArgon2id(pw, salt, { t: 2, m: 19456, p: 1, dkLen: 32 });
    expect(hex(ours)).toBe(hex(theirs));
  });

  it('wrappingKey = HKDF-SHA256(Argon2id(password) ‖ SecretKey)', () => {
    const sk = fromHex('00112233445566778899aabbccddeeff');
    const params = { algorithm: 'argon2id' as const, memory: 19456, iterations: 2, parallelism: 1, salt: toBase64(salt) };
    const got = deriveWrappingKey('pässword', sk, params);
    const pw = utf8('pässword'.normalize('NFKC'));
    const want = hkdf(sha256, concat(nobleArgon2id(pw, salt, { t: 2, m: 19456, p: 1, dkLen: 32 }), sk), salt, utf8('passlatch/v1/wrapping-key'), 32);
    expect(hex(got)).toBe(hex(want));
    expect(hex(deriveWrappingKey('pässword', flip(sk, 0), params))).not.toBe(hex(got));
    expect(hex(deriveWrappingKey('passwörd', sk, params))).not.toBe(hex(got));
  });

  it('defaults to 64 MiB, 3 passes, 1 lane and validates parameters', () => {
    const p = newKdfParams();
    expect(p).toMatchObject({ algorithm: 'argon2id', memory: 65536, iterations: 3, parallelism: 1 });
    expect(fromBase64(p.salt)).toHaveLength(16);
    expect(() => validateKdf({ ...p, parallelism: 4 })).toThrow();
    expect(() => validateKdf({ ...p, memory: 1024 })).toThrow();
  });
});

describe('account keys', () => {
  it('wraps the vault key and rejects tampering or the wrong key', () => {
    const wk = randomBytes(32);
    const vk = generateVaultKey();
    const w = wrapVaultKey(wk, vk);
    expect(unwrapVaultKey(wk, w)).toEqual(vk);
    expect(() => unwrapVaultKey(wk, flip(w, w.length - 1))).toThrow(DecryptError);
    expect(() => unwrapVaultKey(randomBytes(32), w)).toThrow(DecryptError);
  });

  it('wraps the private keys with the vault key', () => {
    const vk = generateVaultKey();
    const { priv } = generateAccountKeys();
    const w = wrapPrivateKeys(vk, priv);
    expect(unwrapPrivateKeys(vk, w)).toEqual(priv);
    expect(() => unwrapPrivateKeys(vk, flip(w, 40))).toThrow(DecryptError);
    // A wrapped vault key cannot be passed off as wrapped private keys.
    expect(() => unwrapPrivateKeys(vk, wrapVaultKey(vk, randomBytes(65)))).toThrow(DecryptError);
  });

  it('signs the public bundle and rejects a changed one', () => {
    const { priv, pub } = generateAccountKeys();
    const bundle = encodePublicBundle(priv);
    expect(bundle).toHaveLength(1 + 1216 + 32 + 64);
    expect(decodePublicBundle(bundle)).toEqual(pub);
    expect(() => decodePublicBundle(flip(bundle, 100))).toThrow();
    expect(() => decodePublicBundle(flip(bundle, bundle.length - 1))).toThrow();
  });

  it('binds own item keys to the item ID', () => {
    const vk = generateVaultKey();
    const ik = generateItemKey();
    const w = wrapItemKey(vk, ik, 'item-a');
    expect(unwrapOwnItemKey(vk, w, 'item-a')).toEqual(ik);
    expect(() => unwrapOwnItemKey(vk, w, 'item-b')).toThrow(DecryptError);
  });
});

describe('sharing (X-Wing)', () => {
  it('uses the X-Wing sizes', () => {
    expect(ml_kem768_x25519.lengths.publicKey).toBe(1216);
    expect(ml_kem768_x25519.lengths.cipherText).toBe(1120);
  });

  it('wraps an item key for a recipient only they can open, for that item only', () => {
    const alice = generateAccountKeys();
    const bob = generateAccountKeys();
    const ik = generateItemKey();
    const bobPub = decodePublicBundle(encodePublicBundle(bob.priv));
    const w = sealItemKeyFor({ email: 'Alice@Example.com', priv: alice.priv }, bobPub, ik, 'item-1');
    expect(w.length).toBeLessThan(4096);
    expect(openSharedItemKey(bob.priv, w, 'item-1')).toEqual(ik);
    expect(unwrapItemKey(generateVaultKey(), bob.priv, w, 'item-1')).toEqual(ik);
    expect(() => openSharedItemKey(alice.priv, w, 'item-1')).toThrow();
    expect(() => openSharedItemKey(bob.priv, w, 'item-2')).toThrow(DecryptError);
    expect(() => openSharedItemKey(bob.priv, flip(w, 500), 'item-1')).toThrow();
    expect(() => openSharedItemKey(bob.priv, flip(w, w.length - 64 - 2), 'item-1')).toThrow(DecryptError);
  });

  it('signs a shared key: who sent it, for which item, for whom', () => {
    const alice = generateAccountKeys();
    const bob = generateAccountKeys();
    const mallory = generateAccountKeys();
    const bobPub = decodePublicBundle(encodePublicBundle(bob.priv));
    const w = sealItemKeyFor({ email: 'alice@example.com', priv: alice.priv }, bobPub, generateItemKey(), 'item-1');
    const p = parseSharedWrap(w);
    expect(p.signed && p.email).toBe('alice@example.com');
    expect(verifySharedWrap(p, 'item-1', bobPub.kem, alice.pub.sig)).toBe(true);
    // Not alice's key, not this item, not for this recipient.
    expect(verifySharedWrap(p, 'item-1', bobPub.kem, mallory.pub.sig)).toBe(false);
    expect(verifySharedWrap(p, 'item-2', bobPub.kem, alice.pub.sig)).toBe(false);
    expect(verifySharedWrap(p, 'item-1', mallory.pub.kem, alice.pub.sig)).toBe(false);
    // Any change to the wrap or the claimed sender breaks it.
    expect(verifySharedWrap(parseSharedWrap(flip(w, 500)), 'item-1', bobPub.kem, alice.pub.sig)).toBe(false);
    expect(verifySharedWrap(parseSharedWrap(flip(w, 4)), 'item-1', bobPub.kem, alice.pub.sig)).toBe(false);
    expect(verifySharedWrap(parseSharedWrap(flip(w, w.length - 1)), 'item-1', bobPub.kem, alice.pub.sig)).toBe(false);
    // Mallory signing in alice's name does not verify as alice.
    const forged = sealItemKeyFor({ email: 'alice@example.com', priv: mallory.priv }, bobPub, generateItemKey(), 'item-1');
    expect(verifySharedWrap(parseSharedWrap(forged), 'item-1', bobPub.kem, alice.pub.sig)).toBe(false);
    expect(() => parseSharedWrap(w.subarray(0, w.length - 1))).toThrow(DecryptError);
  });
});

describe('items', () => {
  const data = { name: 'Bank', password: 'hunter2', tags: ['money'] };

  it('round-trips and pads to 256 bytes', () => {
    const k = generateItemKey();
    const { nonce, ciphertext } = encryptItem(k, 'id-1', 3, data);
    expect((ciphertext.length - 16) % 256).toBe(0);
    expect(decryptItem(k, 'id-1', 3, nonce, ciphertext)).toEqual(data);
  });

  it('fails for a changed byte, a swapped item ID or a wrong version', () => {
    const k = generateItemKey();
    const { nonce, ciphertext } = encryptItem(k, 'id-1', 3, data);
    expect(() => decryptItem(k, 'id-1', 3, nonce, flip(ciphertext, 10))).toThrow(DecryptError);
    expect(() => decryptItem(k, 'id-2', 3, nonce, ciphertext)).toThrow(DecryptError);
    expect(() => decryptItem(k, 'id-1', 2, nonce, ciphertext)).toThrow(DecryptError);
    expect(() => decryptItem(k, 'id-1', 4, nonce, ciphertext)).toThrow(DecryptError);
    expect(() => decryptItem(generateItemKey(), 'id-1', 3, nonce, ciphertext)).toThrow(DecryptError);
  });
});
