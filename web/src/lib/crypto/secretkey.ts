// The Secret Key: 128 random bits shown as A3-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX.
// 26 Crockford base32 characters carry the key, 4 more are a checksum so a
// typo is caught before it reaches the KDF.
import { sha256 } from '@noble/hashes/sha2.js';
import { concat, equalBytes, randomBytes, utf8 } from './bytes';

export const SECRET_KEY_BYTES = 16;
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const PREFIX = 'A3';
const KEY_CHARS = 26;
const CHECK_CHARS = 4;

export const generateSecretKey = (): Uint8Array => randomBytes(SECRET_KEY_BYTES);

function toBase32(b: Uint8Array, chars: number): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of b) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5 && out.length < chars) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (out.length < chars && bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out.slice(0, chars);
}

function fromBase32(s: string, bytes: number): Uint8Array | null {
  const out = new Uint8Array(bytes);
  let bits = 0;
  let value = 0;
  let i = 0;
  for (const c of s) {
    const v = ALPHABET.indexOf(c);
    if (v < 0) return null;
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      if (i < bytes) out[i++] = (value >>> (bits - 8)) & 0xff;
      bits -= 8;
    }
  }
  return i === bytes ? out : null;
}

const checksum = (key: Uint8Array): string => toBase32(sha256(concat(utf8('passlatch/v1/secret-key'), key)), CHECK_CHARS);

export function formatSecretKey(key: Uint8Array): string {
  if (key.length !== SECRET_KEY_BYTES) throw new Error('bad secret key');
  const body = toBase32(key, KEY_CHARS) + checksum(key);
  const groups = body.match(/.{1,6}/g) ?? [];
  return [PREFIX, ...groups].join('-');
}

/** Lenient input cleanup: case, spaces, dashes, and O/I/L look-alikes. */
export function normalizeSecretKeyInput(input: string): string {
  let s = input.toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.startsWith(PREFIX) && s.length === PREFIX.length + KEY_CHARS + CHECK_CHARS) s = s.slice(PREFIX.length);
  return s;
}

export type SecretKeyParse = { ok: true; key: Uint8Array } | { ok: false; reason: 'length' | 'characters' | 'checksum' };

export function parseSecretKey(input: string): SecretKeyParse {
  const s = normalizeSecretKeyInput(input);
  if (s.length !== KEY_CHARS + CHECK_CHARS) return { ok: false, reason: 'length' };
  const key = fromBase32(s.slice(0, KEY_CHARS), SECRET_KEY_BYTES);
  if (!key) return { ok: false, reason: 'characters' };
  if (!equalBytes(utf8(checksum(key)), utf8(s.slice(KEY_CHARS)))) return { ok: false, reason: 'checksum' };
  return { ok: true, key };
}

/** Characters (1-based positions within the 30 body characters) used to confirm the kit was saved. */
export function confirmationPositions(): number[] {
  const picks = new Set<number>();
  const r = randomBytes(16);
  for (const b of r) {
    picks.add((b % (KEY_CHARS + CHECK_CHARS)) + 1);
    if (picks.size === 4) break;
  }
  return [...picks].sort((a, b) => a - b);
}

export function charAt(formatted: string, position: number): string {
  return normalizeSecretKeyInput(formatted)[position - 1] ?? '';
}
