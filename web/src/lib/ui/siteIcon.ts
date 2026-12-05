// Website icons, fetched by the passlatch server (never by the browser from
// the site itself) and turned into data: URLs, which the CSP allows for
// images and which keep the canvas readable for colour sampling.
import { api } from '../api/client';
import { safeHref } from '../vault/types';

export type IconLook =
  /** The icon has its own solid background: the tile takes that colour. */
  | { kind: 'solid'; src: string; color: string }
  /** A shape on transparency: the tile gets a soft tint of its colour. */
  | { kind: 'tint'; src: string; color: string }
  /** Black, white or grey: the neutral tile. */
  | { kind: 'neutral'; src: string };

const cache = new Map<string, Promise<IconLook | null>>();

/** The host to ask for, or null for URLs that have none worth fetching. */
export function iconHost(url: string | undefined): string | null {
  const href = safeHref(url);
  if (!href) return null;
  const host = new URL(href).hostname.replace(/^www\./, '').toLowerCase();
  if (!host.includes('.') || /^[\d.]+$/.test(host) || host.startsWith('[')) return null;
  return host;
}

export function siteIcon(host: string): Promise<IconLook | null> {
  let p = cache.get(host);
  if (!p) {
    p = load(host).catch(() => null);
    cache.set(host, p);
  }
  return p;
}

async function load(host: string): Promise<IconLook | null> {
  const { data, response } = await api.GET('/icons/{host}', { params: { path: { host } }, parseAs: 'blob' });
  if (response.status === 429) {
    cache.delete(host); // try again next time rather than remembering a miss
    return null;
  }
  if (!response.ok || !(data instanceof Blob) || !data.type.startsWith('image/')) return null;
  const src = await toDataUrl(data);
  const img = await decode(src);
  return analyse(img, src);
}

function toDataUrl(b: Blob): Promise<string> {
  return new Promise((res, rej) => {
    const r = new FileReader();
    r.onload = () => res(String(r.result));
    r.onerror = () => rej(r.error);
    r.readAsDataURL(b);
  });
}

function decode(src: string): Promise<HTMLImageElement> {
  return new Promise((res, rej) => {
    const img = new Image();
    img.onload = () => res(img);
    img.onerror = () => rej(new Error('undecodable icon'));
    img.src = src;
  });
}

const N = 32;

export function analyse(img: CanvasImageSource, src: string): IconLook {
  const c = document.createElement('canvas');
  c.width = c.height = N;
  const ctx = c.getContext('2d', { willReadFrequently: true });
  if (!ctx) return { kind: 'neutral', src };
  ctx.drawImage(img, 0, 0, N, N);
  const px = ctx.getImageData(0, 0, N, N).data;
  return lookFromPixels(px, src);
}

/** Exported for tests: decide the tile look from 32×32 RGBA pixels. */
export function lookFromPixels(px: Uint8ClampedArray, src: string): IconLook {
  const at = (x: number, y: number) => {
    const i = (y * N + x) * 4;
    return [px[i]!, px[i + 1]!, px[i + 2]!, px[i + 3]!] as const;
  };

  // 1. Its own background: the border is opaque and nearly one colour.
  //    Sampled one pixel in, past any anti-aliased rounded corner.
  const edge: (readonly [number, number, number, number])[] = [];
  for (let i = 2; i < N - 2; i++) edge.push(at(i, 1), at(i, N - 2), at(1, i), at(N - 2, i));
  const opaque = edge.filter((p) => p[3] > 220);
  if (opaque.length / edge.length > 0.9) {
    const avg = mean(opaque);
    const spread = Math.max(...opaque.map((p) => dist(p, avg)));
    if (spread < 48) return { kind: 'solid', src, color: rgb(avg) };
  }

  // 2. Otherwise the dominant chromatic colour, weighting vivid pixels.
  const buckets = new Map<number, { w: number; r: number; g: number; b: number }>();
  for (let i = 0; i < px.length; i += 4) {
    const a = px[i + 3]!;
    if (a < 128) continue;
    const r = px[i]!, g = px[i + 1]!, b = px[i + 2]!;
    const { s, l } = hsl(r, g, b);
    if (s < 0.2 || l < 0.1 || l > 0.92) continue; // greys, black, white
    const key = ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4);
    const e = buckets.get(key) ?? { w: 0, r: 0, g: 0, b: 0 };
    const w = 1 + 3 * s;
    e.w += w;
    e.r += r * w;
    e.g += g * w;
    e.b += b * w;
    buckets.set(key, e);
  }
  let best: { w: number; r: number; g: number; b: number } | null = null;
  let total = 0;
  for (const e of buckets.values()) {
    total += e.w;
    if (!best || e.w > best.w) best = e;
  }
  if (!best || total < 12) return { kind: 'neutral', src };
  return { kind: 'tint', src, color: rgb([best.r / best.w, best.g / best.w, best.b / best.w]) };
}

function mean(ps: readonly (readonly number[])[]): [number, number, number] {
  const s = [0, 0, 0];
  for (const p of ps) for (let i = 0; i < 3; i++) s[i]! += p[i]!;
  return [s[0]! / ps.length, s[1]! / ps.length, s[2]! / ps.length];
}

function dist(a: readonly number[], b: readonly number[]): number {
  return Math.hypot(a[0]! - b[0]!, a[1]! - b[1]!, a[2]! - b[2]!);
}

function rgb(c: readonly number[]): string {
  return `rgb(${Math.round(c[0]!)} ${Math.round(c[1]!)} ${Math.round(c[2]!)})`;
}

function hsl(r: number, g: number, b: number): { s: number; l: number } {
  const max = Math.max(r, g, b) / 255;
  const min = Math.min(r, g, b) / 255;
  const l = (max + min) / 2;
  const d = max - min;
  const s = d === 0 ? 0 : d / (1 - Math.abs(2 * l - 1));
  return { s, l };
}
