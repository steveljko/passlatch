// Password strength estimate: a deliberately conservative entropy guess
// that penalises the patterns guessing tools try first. It is a hint for
// the user, not a security boundary.

export interface Strength {
  score: 0 | 1 | 2 | 3 | 4;
  bits: number;
  label: string;
  tips: string[];
}

const COMMON = new Set(
  (
    'password passw0rd 123456 12345678 123456789 1234567890 qwerty qwertyuiop abc123 111111 letmein welcome ' +
    'monkey dragon football baseball iloveyou admin login princess sunshine master shadow superman trustno1 ' +
    'hello freedom whatever starwars passlatch secret azerty 000000 654321 123123 qazwsx zaq12wsx asdfgh ' +
    'asdfghjkl password1 changeme summer winter'
  ).split(' '),
);
const RUNS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', 'abcdefghijklmnopqrstuvwxyz'];
const RUNS_BOTH = [...RUNS, ...RUNS.map((r) => [...r].reverse().join(''))];
const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'] as const;

function poolSize(pw: string): number {
  let n = 0;
  if (/[a-z]/.test(pw)) n += 26;
  if (/[A-Z]/.test(pw)) n += 26;
  if (/[0-9]/.test(pw)) n += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) n += 33;
  return n || 1;
}

/** Length after collapsing repeats and keyboard/alphabet runs of 3+ to 2 characters each. */
function effectiveLength(lower: string): number {
  let effective = 0;
  let i = 0;
  while (i < lower.length) {
    let j = i + 1;
    while (j < lower.length && lower[j] === lower[i]) j++;
    if (j - i < 3) {
      j = i + 1;
      if (i + 3 <= lower.length) {
        const run = RUNS_BOTH.find((r) => r.includes(lower.slice(i, i + 3)));
        if (run) {
          j = i + 3;
          while (j < lower.length && run.includes(lower.slice(i, j + 1))) j++;
        }
      }
    }
    effective += j - i >= 3 ? 2 : j - i;
    i = j;
  }
  return effective;
}

export function estimateStrength(pw: string): Strength {
  if (!pw) return { score: 0, bits: 0, label: LABELS[0], tips: ['Enter a password.'] };
  const tips: string[] = [];
  const lower = pw.toLowerCase();
  const effective = effectiveLength(lower);
  let bits = effective * Math.log2(poolSize(pw));
  if (COMMON.has(lower) || COMMON.has(lower.replace(/[0-9!@#$%^&*.?]+$/, ''))) {
    bits = Math.min(bits, 10);
    tips.push('This is one of the most common passwords.');
  } else if (lower.split(/[^a-z]+/).some((w) => w.length >= 4 && COMMON.has(w))) {
    bits -= 10;
  }
  if (/^[a-z]+[0-9]{1,4}[!.?]?$/i.test(pw)) {
    bits -= 8;
    tips.push('A word followed by a few digits is guessed early.');
  }
  if (/(19|20)\d\d/.test(pw)) tips.push('Years are easy to guess.');
  if (effective < pw.length) tips.push('Avoid repeats and runs like "aaa" or "qwerty".');
  bits = Math.max(0, Math.round(bits));
  const score = (bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4) as Strength['score'];
  if (score < 3 && pw.length < 14) tips.push('Make it longer: four or more random words work well.');
  return { score, bits, label: LABELS[score], tips: [...new Set(tips)] };
}

/** Weak for the "Weak passwords" filter. */
export const isWeak = (pw: string | undefined): boolean => !!pw && estimateStrength(pw).score < 2;
