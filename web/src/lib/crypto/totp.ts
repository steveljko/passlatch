// Time-based one-time codes (RFC 6238 over RFC 4226 HOTP).
import { hmac } from '@noble/hashes/hmac.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';

export interface TotpConfig {
  secret: Uint8Array;
  digits: number;
  period: number;
  algorithm: 'SHA1' | 'SHA256' | 'SHA512';
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(s: string): Uint8Array | null {
  const clean = s.toUpperCase().replace(/[\s=-]/g, '');
  if (!clean || /[^A-Z2-7]/.test(clean)) return null;
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const c of clean) {
    value = ((value << 5) | B32.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** Accepts a bare base32 secret or an otpauth://totp/… URI. */
export function parseTotp(input: string): TotpConfig | null {
  const s = input.trim();
  if (!s) return null;
  if (s.toLowerCase().startsWith('otpauth://')) {
    let u: URL;
    try {
      u = new URL(s);
    } catch {
      return null;
    }
    if (u.host.toLowerCase() !== 'totp') return null;
    const secret = base32Decode(u.searchParams.get('secret') ?? '');
    if (!secret || secret.length < 10) return null;
    const algorithm = (u.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
    const digits = Number(u.searchParams.get('digits') ?? 6);
    const period = Number(u.searchParams.get('period') ?? 30);
    if (algorithm !== 'SHA1' && algorithm !== 'SHA256' && algorithm !== 'SHA512') return null;
    if (![6, 7, 8].includes(digits) || !(period >= 1 && period <= 300)) return null;
    return { secret, digits, period, algorithm };
  }
  const secret = base32Decode(s);
  return secret && secret.length >= 10 ? { secret, digits: 6, period: 30, algorithm: 'SHA1' } : null;
}

export function hotp(c: TotpConfig, counter: number): string {
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const hash = c.algorithm === 'SHA256' ? sha256 : c.algorithm === 'SHA512' ? sha512 : sha1;
  const mac = hmac(hash, c.secret, msg);
  const off = mac[mac.length - 1]! & 0x0f;
  const bin = ((mac[off]! & 0x7f) << 24) | (mac[off + 1]! << 16) | (mac[off + 2]! << 8) | mac[off + 3]!;
  return String(bin % 10 ** c.digits).padStart(c.digits, '0');
}

export function totp(c: TotpConfig, nowMs = Date.now()): { code: string; remaining: number } {
  const t = Math.floor(nowMs / 1000);
  return { code: hotp(c, Math.floor(t / c.period)), remaining: c.period - (t % c.period) };
}
