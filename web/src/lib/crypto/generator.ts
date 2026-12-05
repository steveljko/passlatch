// Password and passphrase generation with unbiased random choices.
import { WORDS } from './wordlist';

export interface PasswordOptions {
  kind: 'password' | 'passphrase';
  length: number;
  lower: boolean;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
  /** passphrase */
  words: number;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

export const DEFAULT_OPTIONS: PasswordOptions = {
  kind: 'password',
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  words: 5,
  separator: '-',
  capitalize: false,
  includeNumber: true,
};

const SETS = {
  lower: 'abcdefghijkmnopqrstuvwxyz',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  digits: '23456789',
  symbols: '!#$%&*+-=?@^_~',
} as const;

type SetName = keyof typeof SETS;
const SET_NAMES: SetName[] = ['lower', 'upper', 'digits', 'symbols'];

/** Uniform integer in [0, n) by rejection sampling. */
export function randomInt(n: number): number {
  if (!(n >= 1 && n <= 2 ** 32)) throw new RangeError('bad range');
  const limit = Math.floor(2 ** 32 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0]! < limit) return buf[0]! % n;
  }
}

const pick = <T>(s: ArrayLike<T>): T => s[randomInt(s.length)]!;
const clampWords = (n: number) => Math.max(3, Math.min(12, n));
const clampLength = (n: number) => Math.max(4, Math.min(128, n));

export function generate(o: PasswordOptions): string {
  if (o.kind === 'passphrase') {
    const words = Array.from({ length: clampWords(o.words) }, () => {
      const w = pick(WORDS);
      return o.capitalize ? w[0]!.toUpperCase() + w.slice(1) : w;
    });
    if (o.includeNumber) {
      const i = randomInt(words.length);
      words[i] = words[i] + String(randomInt(10));
    }
    return words.join(o.separator);
  }
  const sets: string[] = SET_NAMES.filter((k) => o[k]).map((k) => SETS[k]);
  if (sets.length === 0) sets.push(SETS.lower);
  const all = sets.join('');
  // One from each chosen set, the rest from all of them, then shuffle.
  const chars = sets.map((s) => pick(s));
  while (chars.length < clampLength(o.length)) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join('');
}

/** Approximate entropy of what generate() produces with these options, in bits. */
export function generatedEntropy(o: PasswordOptions): number {
  if (o.kind === 'passphrase') {
    const n = clampWords(o.words);
    return n * Math.log2(WORDS.length) + (o.includeNumber ? Math.log2(10 * n) : 0);
  }
  const size = SET_NAMES.filter((k) => o[k]).reduce((a, k) => a + SETS[k].length, 0) || SETS.lower.length;
  return clampLength(o.length) * Math.log2(size);
}
