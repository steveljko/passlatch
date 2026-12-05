// Key verification for sharing.
//
// The server hands out everyone's public key. A dishonest server could hand
// out its own key instead and read what is shared. To rule that out, two
// people compare a safety number once (in person or on a call): it is made
// from both emails and both public keys, and both of them see the same one.
// After that the key is pinned, and any change stops sharing until the new
// number has been compared.
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { concat, utf8 } from './bytes';
import type { PublicKeys } from './keys';

const ID_LABEL = utf8('passlatch key id v1');
const SN_LABEL = utf8('passlatch safety number v1');

function lenPrefixed(b: Uint8Array): Uint8Array {
  const n = new Uint8Array(4);
  new DataView(n.buffer).setUint32(0, b.length);
  return concat(n, b);
}

/** A stable identifier of someone's sharing keys, used to pin them. */
export function keyId(pub: PublicKeys): string {
  return [...sha256(concat(ID_LABEL, pub.kem, pub.sig))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function part(email: string, pub: PublicKeys): Uint8Array {
  return sha512(concat(SN_LABEL, lenPrefixed(utf8(email.trim().toLowerCase())), lenPrefixed(pub.kem), lenPrefixed(pub.sig)));
}

/**
 * The safety number of two people: 8 groups of 5 digits (about 133 bits),
 * the same whichever of them computes it.
 */
export function safetyNumber(a: { email: string; pub: PublicKeys }, b: { email: string; pub: PublicKeys }): string[] {
  const [first, second] = [part(a.email, a.pub), part(b.email, b.pub)].sort(compare);
  const h = sha512(concat(SN_LABEL, first!, second!));
  const groups: string[] = [];
  for (let i = 0; i < 8; i++) {
    let v = 0;
    for (let j = 0; j < 5; j++) v = v * 256 + h[i * 5 + j]!;
    groups.push(String(v % 100000).padStart(5, '0'));
  }
  return groups;
}

function compare(x: Uint8Array, y: Uint8Array): number {
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return x.length - y.length;
}
