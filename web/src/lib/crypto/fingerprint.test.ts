import { describe, expect, it } from 'vitest';
import { keyId, safetyNumber } from './fingerprint';
import { generateAccountKeys } from './keys';

describe('safety numbers', () => {
  const alice = { email: 'alice@example.com', pub: generateAccountKeys().pub };
  const bob = { email: 'bob@example.com', pub: generateAccountKeys().pub };

  it('is the same for both people', () => {
    const n = safetyNumber(alice, bob);
    expect(n).toHaveLength(8);
    n.forEach((g) => expect(g).toMatch(/^\d{5}$/));
    expect(safetyNumber(bob, alice)).toEqual(n);
    expect(safetyNumber({ ...bob, email: ' BOB@example.com ' }, alice)).toEqual(n);
  });

  it('changes when a key or an email changes', () => {
    const n = safetyNumber(alice, bob).join('');
    const mallory = generateAccountKeys().pub;
    expect(safetyNumber(alice, { ...bob, pub: mallory }).join('')).not.toBe(n);
    expect(safetyNumber(alice, { ...bob, pub: { ...bob.pub, sig: mallory.sig } }).join('')).not.toBe(n);
    expect(safetyNumber(alice, { ...bob, email: 'bob2@example.com' }).join('')).not.toBe(n);
  });

  it('identifies keys stably', () => {
    expect(keyId(bob.pub)).toBe(keyId({ kem: bob.pub.kem.slice(), sig: bob.pub.sig.slice() }));
    expect(keyId(bob.pub)).toMatch(/^[0-9a-f]{64}$/);
    expect(keyId(bob.pub)).not.toBe(keyId(alice.pub));
  });
});
