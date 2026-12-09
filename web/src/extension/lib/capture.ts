// Logins typed into a page, held by the background script until the
// "save this login?" bar has asked about them. They live in storage.session:
// in memory only, and readable by the extension's own pages, never by the
// in-page script or by web pages. Each is forgotten after CAPTURE_TTL_MS,
// when it is answered, when its tab closes, and when the vault locks.
import { ext } from './browser';

export const CAPTURE_TTL_MS = 3 * 60_000;
/** A username typed on a first sign-in step waits this long for its password. */
const USERNAME_TTL_MS = 5 * 60_000;
/** After the bar is first shown it may show again for this long: logins
 *  often redirect once or twice before the page settles. */
const RESHOW_MS = 10_000;
const MAX_NEVER = 500;

export interface Capture {
  host: string;
  origin: string;
  username: string;
  password: string;
  at: number;
  shownAt?: number;
}

interface Typed {
  host: string;
  username: string;
  at: number;
}

interface Stored {
  captures?: Record<string, Capture>;
  typedUsers?: Record<string, Typed>;
}

const session = ext.storage.session;

async function read(): Promise<Required<Stored>> {
  const s = (await session.get(['captures', 'typedUsers'])) as Stored;
  return { captures: s.captures ?? {}, typedUsers: s.typedUsers ?? {} };
}

/** The same site, roughly: a.example.com and b.example.com. Only used to
 *  join a username from one sign-in step to the password from the next. */
function sameSite(a: string, b: string): boolean {
  const base = (h: string) => h.split('.').slice(-2).join('.');
  return a === b || (a.includes('.') && base(a) === base(b));
}

/** Never offer to save on these hosts ("Never for this site"). */
export async function neverHosts(): Promise<string[]> {
  return ((await ext.storage.local.get('neverSave')).neverSave as string[] | undefined) ?? [];
}

export async function addNever(host: string): Promise<void> {
  const list = (await neverHosts()).filter((h) => h !== host);
  list.push(host);
  await ext.storage.local.set({ neverSave: list.slice(-MAX_NEVER) });
}

export async function removeNever(host: string): Promise<void> {
  await ext.storage.local.set({ neverSave: (await neverHosts()).filter((h) => h !== host) });
}

/**
 * Something was submitted on pageUrl in tab. A password makes a capture;
 * a username alone (a first sign-in step) is kept to join the password
 * typed on the next step.
 */
export async function record(tab: number, pageUrl: string, username: string, password: string, now = Date.now()): Promise<void> {
  let u: URL;
  try {
    u = new URL(pageUrl);
  } catch {
    return;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
  const host = u.hostname.toLowerCase();
  if ((await neverHosts()).includes(host)) return;
  const s = await read();
  const key = String(tab);
  username = username.trim().slice(0, 256);
  if (!password) {
    if (!username) return;
    s.typedUsers[key] = { host, username, at: now };
    await session.set({ typedUsers: s.typedUsers });
    return;
  }
  const typed = s.typedUsers[key];
  if (!username && typed && now - typed.at < USERNAME_TTL_MS && sameSite(typed.host, host)) username = typed.username;
  delete s.typedUsers[key];
  s.captures[key] = { host, origin: u.origin, username, password: password.slice(0, 1024), at: now };
  await session.set({ captures: s.captures, typedUsers: s.typedUsers });
}

/** The capture waiting in tab, if it is still fresh. */
export async function pending(tab: number, now = Date.now()): Promise<Capture | undefined> {
  const c = (await read()).captures[String(tab)];
  if (!c || now - c.at > CAPTURE_TTL_MS) return undefined;
  if ((await neverHosts()).includes(c.host)) return undefined;
  return c;
}

/** Whether the page in tab should show the bar now. */
export async function shouldShow(tab: number, now = Date.now()): Promise<boolean> {
  const c = await pending(tab, now);
  return !!c && (!c.shownAt || now - c.shownAt < RESHOW_MS);
}

/** The bar asks for the capture: hand it over and note when. */
export async function take(tab: number, now = Date.now()): Promise<Capture | undefined> {
  const c = await pending(tab, now);
  if (!c) return undefined;
  if (!c.shownAt) {
    const s = await read();
    s.captures[String(tab)] = { ...c, shownAt: now };
    await session.set({ captures: s.captures });
  }
  return c;
}

/** Answered (saved, not now, never): forget it. */
export async function forget(tab: number): Promise<void> {
  const s = await read();
  delete s.captures[String(tab)];
  delete s.typedUsers[String(tab)];
  await session.set({ captures: s.captures, typedUsers: s.typedUsers });
}

/** The vault locked: forget every typed password. */
export async function forgetAll(): Promise<void> {
  await session.remove(['captures', 'typedUsers']);
}
