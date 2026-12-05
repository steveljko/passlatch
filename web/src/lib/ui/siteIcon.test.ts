import { describe, expect, it } from 'vitest';
import { iconHost, lookFromPixels } from './siteIcon';

const N = 32;
function canvas(fill: (x: number, y: number) => [number, number, number, number]): Uint8ClampedArray {
  const px = new Uint8ClampedArray(N * N * 4);
  for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) px.set(fill(x, y), (y * N + x) * 4);
  return px;
}
const inCircle = (x: number, y: number, r: number) => (x - 15.5) ** 2 + (y - 15.5) ** 2 < r * r;

describe('icon tile look', () => {
  it('takes the background colour of an icon with its own background', () => {
    const px = canvas((x, y) => (inCircle(x, y, 6) ? [255, 255, 255, 255] : [31, 111, 235, 255]));
    expect(lookFromPixels(px, 's')).toEqual({ kind: 'solid', src: 's', color: 'rgb(31 111 235)' });
  });
  it('tints with the dominant colour of a shape on transparency', () => {
    const px = canvas((x, y) => (inCircle(x, y, 12) ? [232, 69, 60, 255] : [0, 0, 0, 0]));
    const look = lookFromPixels(px, 's');
    expect(look.kind).toBe('tint');
    expect(look).toMatchObject({ color: 'rgb(232 69 60)' });
  });
  it('prefers the vivid colour over large grey areas', () => {
    const px = canvas((x, y) => (y < 8 ? [0, 0, 0, 0] : y < 24 ? [120, 120, 120, 255] : x < 20 ? [45, 164, 78, 255] : [0, 0, 0, 0]));
    expect(lookFromPixels(px, 's')).toMatchObject({ kind: 'tint', color: 'rgb(45 164 78)' });
  });
  it('stays neutral for black, white and grey icons', () => {
    const px = canvas((x, y) => (inCircle(x, y, 12) ? [20, 20, 20, 255] : [0, 0, 0, 0]));
    expect(lookFromPixels(px, 's').kind).toBe('neutral');
  });
  it('does not mistake a bordered transparent icon for a solid one', () => {
    const px = canvas((x, y) => (x === 0 || y === 0 || x === N - 1 || y === N - 1 ? [200, 0, 0, 255] : [0, 0, 0, 0]));
    expect(lookFromPixels(px, 's').kind).not.toBe('solid');
  });
});

describe('iconHost', () => {
  it('asks only for public-looking host names', () => {
    expect(iconHost('https://www.GitHub.com/login')).toBe('github.com');
    expect(iconHost('mail.google.com')).toBe('mail.google.com');
    expect(iconHost('https://192.168.1.1')).toBeNull();
    expect(iconHost('http://nas:5000')).toBeNull();
    expect(iconHost('javascript:alert(1)')).toBeNull();
    expect(iconHost(undefined)).toBeNull();
  });
});
