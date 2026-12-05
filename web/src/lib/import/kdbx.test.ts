// Fixtures were made with pykeepass and verified with keepassxc-cli 2.7:
// password "fixture-pass"; Argon2d + AES-256 and Argon2id + ChaCha20.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { KdbxError, readKdbx } from './kdbx';
import { parseXml } from './xml';

const fixture = (n: string) => new Uint8Array(readFileSync(new URL(`./fixtures/${n}`, import.meta.url)));

describe.each(['argon2d-aes.kdbx', 'argon2id-chacha.kdbx'])('KDBX 4 import (%s)', (name) => {
  it('reads entries, groups, protected values, tags, OTP and custom fields', async () => {
    const entries = await readKdbx(fixture(name), 'fixture-pass');
    const by = (t: string) => entries.find((e) => e.title === t)!;
    expect(entries.map((e) => e.title).sort()).toEqual(['Custom', 'Database', 'Example Site', 'Home Wi-Fi']);
    expect(by('Example Site')).toMatchObject({ username: 'alice', password: 'S3cret "quoted" & <xml>', url: 'https://example.com', notes: 'line one\nline two', groupPath: ['Work'] });
    expect(by('Example Site').tags).toEqual(['dev', 'Two Words']);
    expect(by('Database')).toMatchObject({ groupPath: ['Work', 'Production'], password: 'pg-p4ss' });
    expect(by('Database').otp).toContain('JBSWY3DPEHPK3PXP');
    expect(by('Home Wi-Fi').groupPath).toEqual([]);
    expect(by('Custom').fields).toEqual([{ label: 'PIN', value: '1234', secret: true }]);
  });

  it('rejects the wrong password and a tampered file', async () => {
    await expect(readKdbx(fixture(name), 'wrong')).rejects.toThrow(KdbxError);
    const f = fixture(name);
    f[f.length - 40] = f[f.length - 40]! ^ 1;
    await expect(readKdbx(f, 'fixture-pass')).rejects.toThrow(KdbxError);
  });
});

describe('xml reader', () => {
  it('handles entities, CDATA, attributes and ignores DTDs', () => {
    const n = parseXml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e "boom">]><a k="1 &amp; 2"><b>x &lt; y &#65;&#x42;</b><c><![CDATA[<raw>]]></c><d/>&e;</a>');
    expect(n.attrs.k).toBe('1 & 2');
    expect(n.children[0]!.text).toBe('x < y AB');
    expect(n.children[1]!.text).toBe('<raw>');
    expect(n.text).toBe('&e;');
  });
  it('rejects mismatched tags', () => {
    expect(() => parseXml('<a><b></a>')).toThrow();
  });
  it('rejects non-KeePass files', async () => {
    await expect(readKdbx(new Uint8Array(100), 'x')).rejects.toThrow('not a KeePass');
  });
});
