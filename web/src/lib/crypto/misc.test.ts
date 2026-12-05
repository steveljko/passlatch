import { describe, expect, it } from 'vitest';
import { utf8 } from './bytes';
import { decryptExport, encryptExport } from './export';
import { DEFAULT_OPTIONS, generate, generatedEntropy, randomInt } from './generator';
import { emergencyKitPdf, kitQrText, parseKitQr } from './kit';
import { charAt, confirmationPositions, formatSecretKey, generateSecretKey, parseSecretKey } from './secretkey';
import { estimateStrength, isWeak } from './strength';
import { hotp, parseTotp, totp } from './totp';
import { forgetSecretKey, openWithDeviceKey, openWithPrf, storedSecretKey, storeWithDeviceKey, storeWithPrf } from './device';

describe('secret key', () => {
  it('formats as A3 and five groups of six, and parses back', () => {
    const k = generateSecretKey();
    const s = formatSecretKey(k);
    expect(s).toMatch(/^A3(-[0-9A-HJKMNP-TV-Z]{6}){5}$/);
    const p = parseSecretKey(s);
    expect(p.ok && p.key).toEqual(k);
  });

  it('accepts sloppy input and catches typos with the checksum', () => {
    const k = generateSecretKey();
    const s = formatSecretKey(k);
    const sloppy = s.toLowerCase().replace(/-/g, ' ');
    expect(parseSecretKey(sloppy).ok).toBe(true);
    expect(parseSecretKey(s.slice(3)).ok).toBe(true); // without A3
    const body = s.replace(/-/g, '').slice(2);
    const i = 7;
    const other = body[i] === '7' ? '8' : '7';
    const typo = 'A3' + body.slice(0, i) + other + body.slice(i + 1);
    expect(parseSecretKey(typo)).toEqual({ ok: false, reason: 'checksum' });
    expect(parseSecretKey('A3-123')).toEqual({ ok: false, reason: 'length' });
  });

  it('picks four confirmation positions', () => {
    const pos = confirmationPositions();
    expect(pos).toHaveLength(4);
    expect(new Set(pos).size).toBe(4);
    const s = formatSecretKey(generateSecretKey());
    for (const p of pos) expect(charAt(s, p)).toMatch(/^[0-9A-Z]$/);
  });
});

describe('totp', () => {
  const secret = utf8('12345678901234567890');
  it('matches the RFC 4226 HOTP vectors', () => {
    const want = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
    want.forEach((w, i) => expect(hotp({ secret, digits: 6, period: 30, algorithm: 'SHA1' }, i)).toBe(w));
  });
  it('matches the RFC 6238 TOTP vectors', () => {
    expect(totp({ secret, digits: 8, period: 30, algorithm: 'SHA1' }, 59_000).code).toBe('94287082');
    expect(totp({ secret: utf8('12345678901234567890123456789012'), digits: 8, period: 30, algorithm: 'SHA256' }, 59_000).code).toBe('46119246');
    const s64 = utf8('1234567890123456789012345678901234567890123456789012345678901234');
    expect(totp({ secret: s64, digits: 8, period: 30, algorithm: 'SHA512' }, 1111111109_000).code).toBe('25091201');
    expect(totp({ secret, digits: 6, period: 30, algorithm: 'SHA1' }, 59_000).remaining).toBe(1);
  });
  it('parses secrets and otpauth URIs', () => {
    expect(parseTotp('JBSW Y3DP EHPK 3PXP')?.digits).toBe(6);
    const c = parseTotp('otpauth://totp/Example:a@b.c?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60&algorithm=SHA256');
    expect(c).toMatchObject({ digits: 8, period: 60, algorithm: 'SHA256' });
    expect(parseTotp('not a secret!')).toBeNull();
    expect(parseTotp('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP')).toBeNull();
  });
});

describe('generator', () => {
  it('honours length and character sets', () => {
    for (let i = 0; i < 50; i++) {
      const pw = generate({ ...DEFAULT_OPTIONS, length: 24 });
      expect(pw).toHaveLength(24);
      expect(pw).toMatch(/[a-z]/);
      expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[0-9]/);
      expect(pw).toMatch(/[^a-zA-Z0-9]/);
    }
    expect(generate({ ...DEFAULT_OPTIONS, upper: false, symbols: false, digits: false, length: 30 })).toMatch(/^[a-z]{30}$/);
  });
  it('makes passphrases from the wordlist', () => {
    const p = generate({ ...DEFAULT_OPTIONS, kind: 'passphrase', words: 6, includeNumber: false });
    expect(p.split('-')).toHaveLength(6);
    expect(generatedEntropy({ ...DEFAULT_OPTIONS, kind: 'passphrase', words: 6, includeNumber: false })).toBeCloseTo(6 * Math.log2(1296));
  });
  it('draws integers uniformly', () => {
    const counts = new Array(6).fill(0);
    for (let i = 0; i < 6000; i++) counts[randomInt(6)]++;
    for (const c of counts) expect(c).toBeGreaterThan(850);
  });
});

describe('strength', () => {
  it('rates common and patterned passwords weak and random ones strong', () => {
    expect(estimateStrength('password').score).toBe(0);
    expect(estimateStrength('Password1!').score).toBeLessThan(2);
    expect(estimateStrength('qwertyuiop123').score).toBeLessThan(2);
    expect(isWeak('summer2024')).toBe(true);
    expect(estimateStrength('vB7#q9Lm$2xR!pW4zT8k').score).toBe(4);
    expect(estimateStrength('acorn-tidy-bunny-swoop-quilt').score).toBeGreaterThanOrEqual(3);
    expect(isWeak(undefined)).toBe(false);
  });
});

describe('emergency kit', () => {
  const kit = { email: 'a@example.com', serverUrl: 'https://vault.example.com', secretKey: formatSecretKey(generateSecretKey()) };
  it('makes a well-formed PDF whose xref points at each object', () => {
    const pdf = emergencyKitPdf(kit);
    const text = String.fromCharCode(...pdf);
    expect(text.startsWith('%PDF-1.4')).toBe(true);
    expect(text).toContain(kit.secretKey);
    const startxref = Number(/startxref\n(\d+)/.exec(text)![1]);
    const entries = text.slice(startxref).split('\n').slice(3, 11);
    entries.forEach((e, i) => expect(text.slice(Number(e.slice(0, 10)), Number(e.slice(0, 10)) + 8)).toBe(`${i + 1} 0 obj\n`));
  });
  it('round-trips the QR payload', () => {
    expect(parseKitQr(kitQrText(kit))).toEqual(kit);
    expect(parseKitQr(kit.secretKey)?.secretKey).toBe(kit.secretKey);
    expect(parseKitQr('https://evil.example')).toBeNull();
  });
});

describe('encrypted export', () => {
  it('round-trips and rejects the wrong password', async () => {
    const f = await encryptExport('export pw', { items: [{ name: 'x' }] });
    expect(JSON.stringify(f)).not.toContain('"name"');
    expect(await decryptExport('export pw', f)).toEqual({ items: [{ name: 'x' }] });
    await expect(decryptExport('wrong', f)).rejects.toThrow();
  });
});

describe('secret key storage on the device', () => {
  it('stores it under a non-extractable key', async () => {
    const sk = generateSecretKey();
    await storeWithDeviceKey('a@example.com', sk);
    const rec = await storedSecretKey('a@example.com');
    expect(rec?.kind).toBe('device');
    expect(rec && 'key' in rec && rec.key.extractable).toBe(false);
    expect(await openWithDeviceKey(rec!)).toEqual(sk);
    await forgetSecretKey('a@example.com');
    expect(await storedSecretKey('a@example.com')).toBeUndefined();
  });
  it('stores it under a passkey PRF output, which must match to open', async () => {
    const sk = generateSecretKey();
    const prf = crypto.getRandomValues(new Uint8Array(32));
    await storeWithPrf('b@example.com', sk, prf, 'cred');
    const rec = (await storedSecretKey('b@example.com'))!;
    expect(rec.kind).toBe('prf');
    expect(await openWithPrf(rec, prf)).toEqual(sk);
    await expect(openWithPrf(rec, new Uint8Array(32))).rejects.toThrow();
  });
});
