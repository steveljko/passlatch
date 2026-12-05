// KeePass KDBX 4 import, decrypted on the device. Supports the Argon2d,
// Argon2id and AES-KDF key derivations, AES-256-CBC and ChaCha20 outer
// ciphers, and ChaCha20 or Salsa20 protected values. Every block is
// checked with its HMAC before anything is decrypted.
import { chacha20 } from '@noble/ciphers/chacha.js';
import { salsa20 } from '@noble/ciphers/salsa.js';
import { ecb } from '@noble/ciphers/aes.js';
import { argon2d, argon2id } from '@noble/hashes/argon2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concat, equalBytes, fromBase64, fromHex, fromUtf8, hex, utf8 } from '../crypto/bytes';
import { parseXml, type XmlNode } from './xml';

export class KdbxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KdbxError';
  }
}

export interface KdbxEntry {
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  otp: string;
  tags: string[];
  groupPath: string[];
  fields: { label: string; value: string; secret: boolean }[];
}

const SIG1 = 0x9aa2d903;
const SIG2 = 0xb54bfb67;
const CIPHER_AES = '31c1f2e6bf714350be5805216afc5aff';
const CIPHER_CHACHA = 'd6038a2b8b6f4cb5a524339a31dbb59a';
const KDF_ARGON2D = 'ef636ddf8c29444b91f7a9a403e30a0c';
const KDF_ARGON2ID = '9e298b1956db4773b23dfc3ec6f0a1e6';
const KDF_AES = 'c9d9f39a628a4460bf740d08c18a4fea';

class Reader {
  o = 0;
  readonly v: DataView;
  constructor(readonly b: Uint8Array) {
    this.v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  }
  need(n: number) {
    if (this.o + n > this.b.length) throw new KdbxError('The file is truncated.');
  }
  u8() {
    this.need(1);
    return this.v.getUint8(this.o++);
  }
  u16() {
    this.need(2);
    const x = this.v.getUint16(this.o, true);
    this.o += 2;
    return x;
  }
  u32() {
    this.need(4);
    const x = this.v.getUint32(this.o, true);
    this.o += 4;
    return x;
  }
  bytes(n: number) {
    this.need(n);
    const x = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return x;
  }
}

type Variant = Map<string, number | bigint | boolean | string | Uint8Array>;

function variantDictionary(b: Uint8Array): Variant {
  const r = new Reader(b);
  const version = r.u16();
  if (version >> 8 !== 1) throw new KdbxError('Unsupported KDF parameters.');
  const out: Variant = new Map();
  for (;;) {
    const type = r.u8();
    if (type === 0) break;
    const key = fromUtf8(r.bytes(r.u32()));
    const val = r.bytes(r.u32());
    const dv = new DataView(val.buffer, val.byteOffset, val.byteLength);
    if (type === 0x04) out.set(key, dv.getUint32(0, true));
    else if (type === 0x05) out.set(key, dv.getBigUint64(0, true));
    else if (type === 0x08) out.set(key, val[0] !== 0);
    else if (type === 0x0c) out.set(key, dv.getInt32(0, true));
    else if (type === 0x0d) out.set(key, dv.getBigInt64(0, true));
    else if (type === 0x18) out.set(key, fromUtf8(val));
    else out.set(key, val.slice());
  }
  return out;
}

const u64le = (n: bigint) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
};

export type KdfRunner = (p: { variant: 'd' | 'id'; password: Uint8Array; salt: Uint8Array; t: number; m: number; p: number; version: number }) => Promise<Uint8Array>;

/** Argon2 inline (tests). The app passes a runner that uses the worker. */
export const inlineArgon2: KdfRunner = async (a) =>
  (a.variant === 'd' ? argon2d : argon2id)(a.password, a.salt, { t: a.t, m: a.m, p: a.p, version: a.version, dkLen: 32 });

function aesKdf(key: Uint8Array, seed: Uint8Array, rounds: bigint): Uint8Array {
  if (rounds > 2_000_000n) throw new KdbxError('This file uses the AES key derivation with too many rounds to open in a browser. Re-save it with Argon2 in KeePass.');
  const cipher = ecb(seed, { disablePadding: true });
  let k = key.slice();
  for (let i = 0n; i < rounds; i++) k = cipher.encrypt(k);
  return sha256(k);
}

export async function readKdbx(file: Uint8Array, password: string, runArgon2: KdfRunner = inlineArgon2): Promise<KdbxEntry[]> {
  const r = new Reader(file);
  if (r.u32() !== SIG1 || r.u32() !== SIG2) throw new KdbxError('This is not a KeePass database.');
  const minor = r.u16();
  const major = r.u16();
  if (major !== 4) throw new KdbxError(`KDBX ${major}.${minor} files are not supported. Save it as KDBX 4 in KeePass or KeePassXC.`);

  let cipherId = '';
  let compressed = false;
  let seed = new Uint8Array();
  let iv = new Uint8Array();
  let kdf: Variant | null = null;
  for (;;) {
    const id = r.u8();
    const data = r.bytes(r.u32());
    if (id === 0) break;
    if (id === 2) cipherId = hex(data);
    else if (id === 3) compressed = new DataView(data.buffer, data.byteOffset).getUint32(0, true) === 1;
    else if (id === 4) seed = data.slice();
    else if (id === 7) iv = data.slice();
    else if (id === 11) kdf = variantDictionary(data);
  }
  const headerEnd = r.o;
  const header = file.subarray(0, headerEnd);
  const headerHash = r.bytes(32);
  const headerHmac = r.bytes(32);
  if (!equalBytes(sha256(header), headerHash)) throw new KdbxError('The file is corrupted (header checksum).');
  if (!kdf || seed.length !== 32) throw new KdbxError('The file header is incomplete.');

  // Composite key (password only) and the KDF.
  const composite = sha256(sha256(utf8(password)));
  const kdfId = hex(kdf.get('$UUID') as Uint8Array);
  let transformed: Uint8Array;
  if (kdfId === KDF_ARGON2D || kdfId === KDF_ARGON2ID) {
    transformed = await runArgon2({
      variant: kdfId === KDF_ARGON2D ? 'd' : 'id',
      password: composite,
      salt: kdf.get('S') as Uint8Array,
      t: Number(kdf.get('I')),
      m: Number(kdf.get('M') as bigint) / 1024,
      p: Number(kdf.get('P')),
      version: Number(kdf.get('V') ?? 0x13),
    });
  } else if (kdfId === KDF_AES) {
    transformed = aesKdf(composite, kdf.get('S') as Uint8Array, kdf.get('R') as bigint);
  } else throw new KdbxError('Unsupported key derivation.');

  const encKey = sha256(concat(seed, transformed));
  const hmacBase = sha512(concat(seed, transformed, new Uint8Array([1])));
  const blockKey = (i: bigint) => sha512(concat(u64le(i), hmacBase));
  if (!equalBytes(hmac(sha256, blockKey(0xffffffffffffffffn), header), headerHmac)) throw new KdbxError('Wrong password, or the file is damaged.');

  // HMAC-checked block stream.
  const parts: Uint8Array[] = [];
  for (let i = 0n; ; i++) {
    const mac = r.bytes(32);
    const sizeBytes = r.bytes(4);
    const size = new DataView(sizeBytes.buffer, sizeBytes.byteOffset).getInt32(0, true);
    const data = r.bytes(size);
    if (!equalBytes(hmac(sha256, blockKey(i), concat(u64le(i), sizeBytes, data)), mac)) throw new KdbxError('The file is damaged (block checksum).');
    if (size === 0) break;
    parts.push(data);
  }
  const encrypted = concat(...parts);

  let plain: Uint8Array;
  if (cipherId === CIPHER_AES) {
    const k = await crypto.subtle.importKey('raw', encKey as BufferSource, 'AES-CBC', false, ['decrypt']);
    plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: iv as BufferSource }, k, encrypted as BufferSource));
  } else if (cipherId === CIPHER_CHACHA) {
    plain = chacha20(encKey, iv, encrypted);
  } else throw new KdbxError('Unsupported cipher (only AES-256 and ChaCha20).');

  if (compressed) plain = new Uint8Array(await new Response(new Blob([plain as BlobPart]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());

  // Inner header.
  const ir = new Reader(plain);
  let streamId = 0;
  let streamKey = new Uint8Array();
  for (;;) {
    const id = ir.u8();
    const data = ir.bytes(ir.u32());
    if (id === 0) break;
    if (id === 1) streamId = new DataView(data.buffer, data.byteOffset).getUint32(0, true);
    if (id === 2) streamKey = data.slice();
  }
  const xml = parseXml(fromUtf8(plain.subarray(ir.o)));
  unprotect(xml, streamId, streamKey);
  return entries(xml);
}

/** XOR protected values with the inner stream, in document order. */
function unprotect(root: XmlNode, streamId: number, key: Uint8Array) {
  const values: XmlNode[] = [];
  const walk = (n: XmlNode) => {
    if (n.name === 'Value' && n.attrs.Protected?.toLowerCase() === 'true') values.push(n);
    n.children.forEach(walk);
  };
  walk(root);
  if (!values.length) return;
  const cts = values.map((v) => fromBase64(v.text.trim()));
  const all = concat(...cts);
  let pt: Uint8Array;
  if (streamId === 3) {
    const h = sha512(key);
    pt = chacha20(h.subarray(0, 32), h.subarray(32, 44), all);
  } else if (streamId === 2) {
    pt = salsa20(sha256(key), fromHex('e830094b97205d2a'), all);
  } else throw new KdbxError('Unsupported protected value stream.');
  let o = 0;
  values.forEach((v, i) => {
    v.text = fromUtf8(pt.subarray(o, o + cts[i]!.length));
    o += cts[i]!.length;
  });
}

const child = (n: XmlNode | undefined, name: string) => n?.children.find((c) => c.name === name);
const STANDARD = new Set(['Title', 'UserName', 'Password', 'URL', 'Notes', 'otp']);

function entries(doc: XmlNode): KdbxEntry[] {
  const file = doc.name === 'KeePassFile' ? doc : child(doc, 'KeePassFile');
  const recycle = child(child(file, 'Meta'), 'RecycleBinUUID')?.text.trim();
  const root = child(child(file, 'Root'), 'Group');
  const out: KdbxEntry[] = [];
  const visit = (g: XmlNode, path: string[], top: boolean) => {
    if (recycle && child(g, 'UUID')?.text.trim() === recycle) return;
    const name = child(g, 'Name')?.text ?? '';
    const here = top ? [] : [...path, name];
    for (const c of g.children) {
      if (c.name === 'Group') visit(c, here, false);
      if (c.name !== 'Entry') continue;
      const s = new Map<string, { value: string; secret: boolean }>();
      for (const st of c.children.filter((x) => x.name === 'String')) {
        const v = child(st, 'Value');
        s.set(child(st, 'Key')?.text ?? '', { value: v?.text ?? '', secret: v?.attrs.Protected?.toLowerCase() === 'true' });
      }
      const get = (k: string) => s.get(k)?.value ?? '';
      out.push({
        title: get('Title'),
        username: get('UserName'),
        password: get('Password'),
        url: get('URL'),
        notes: get('Notes'),
        otp: get('otp'),
        tags: (child(c, 'Tags')?.text ?? '').split(/[;,]/).map((t) => t.trim()).filter(Boolean),
        groupPath: here,
        fields: [...s.entries()].filter(([k, v]) => !STANDARD.has(k) && v.value).map(([label, v]) => ({ label, value: v.value, secret: v.secret })),
      });
    }
  };
  if (root) visit(root, [], true);
  return out;
}
