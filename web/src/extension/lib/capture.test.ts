import { beforeEach, describe, expect, it, vi } from 'vitest';

// storage.session and storage.local, in memory.
const areas: Record<'session' | 'local', Record<string, unknown>> = { session: {}, local: {} };
const area = (name: 'session' | 'local') => ({
  get: async (k: string | string[]) => {
    const keys = Array.isArray(k) ? k : [k];
    return Object.fromEntries(keys.filter((x) => x in areas[name]).map((x) => [x, structuredClone(areas[name][x])]));
  },
  set: async (o: Record<string, unknown>) => void Object.assign(areas[name], structuredClone(o)),
  remove: async (k: string | string[]) => {
    for (const x of Array.isArray(k) ? k : [k]) delete areas[name][x];
  },
});
vi.mock('./browser', () => ({ ext: { storage: { session: area('session'), local: area('local') } } }));

const c = await import('./capture');

beforeEach(() => {
  areas.session = {};
  areas.local = {};
});

describe('captured logins', () => {
  it('keeps a typed login for its tab and hands it to the bar', async () => {
    await c.record(1, 'https://login.example.com/signin?next=/', 'me@example.com', 'pw-1', 1000);
    expect(await c.shouldShow(1, 2000)).toBe(true);
    expect(await c.shouldShow(2, 2000)).toBe(false);
    const got = await c.take(1, 2000);
    expect(got).toMatchObject({ host: 'login.example.com', origin: 'https://login.example.com', username: 'me@example.com', password: 'pw-1' });
  });

  it('forgets it after three minutes', async () => {
    await c.record(1, 'https://example.com/', 'me', 'pw', 0);
    expect(await c.pending(1, c.CAPTURE_TTL_MS - 1)).toBeDefined();
    expect(await c.pending(1, c.CAPTURE_TTL_MS + 1)).toBeUndefined();
  });

  it('shows the bar again only shortly after it was first shown', async () => {
    await c.record(1, 'https://example.com/', 'me', 'pw', 0);
    await c.take(1, 1000);
    expect(await c.shouldShow(1, 5000)).toBe(true); // a redirect
    expect(await c.shouldShow(1, 20_000)).toBe(false);
  });

  it('joins a username from a first step to the password from the next', async () => {
    await c.record(1, 'https://accounts.example.com/identifier', 'me@example.com', '', 0);
    await c.record(1, 'https://auth.example.com/password', '', 'pw', 1000);
    expect((await c.pending(1, 2000))?.username).toBe('me@example.com');
    // Not from another site.
    await c.record(2, 'https://example.org/', 'other', '', 0);
    await c.record(2, 'https://example.com/', '', 'pw', 1000);
    expect((await c.pending(2, 2000))?.username).toBe('');
  });

  it('never keeps anything for a host marked never, or for other schemes', async () => {
    await c.addNever('example.com');
    await c.record(1, 'https://example.com/', 'me', 'pw');
    await c.record(2, 'file:///tmp/x.html', 'me', 'pw');
    expect(await c.pending(1)).toBeUndefined();
    expect(await c.pending(2)).toBeUndefined();
    await c.removeNever('example.com');
    expect(await c.neverHosts()).toEqual([]);
  });

  it('forgets on answer and on lock', async () => {
    await c.record(1, 'https://a.example/', 'me', 'pw');
    await c.record(2, 'https://b.example/', 'me', 'pw');
    await c.forget(1);
    expect(await c.pending(1)).toBeUndefined();
    expect(await c.pending(2)).toBeDefined();
    await c.forgetAll();
    expect(await c.pending(2)).toBeUndefined();
  });
});
