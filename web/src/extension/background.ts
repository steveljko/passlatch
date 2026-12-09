// The background script: auto-lock, locking with the screen, keeping an
// unlocked session alive, clearing copied secrets after their time, and the
// go-between for the in-page features (logins typed into a page, waiting for
// the save bar). It never sees a master password or the vault; it only
// removes keys from storage.
import { ext } from './lib/browser';
import * as capture from './lib/capture';
import { clearClipboardHere } from './lib/clear';
import { syncInline } from './lib/inline';
import type { FromFrame, FromPage, WhoAmI } from './lib/inline-messages';
import type { Message, SessionState } from './lib/messages';
import { forgetLegacyPins, QUICK_KEY } from './lib/quick-store';
import { loadSettings, serverOrigin } from './lib/settings';

const TICK = 'tick';
const CLIP = 'clipboard';
const PING_EVERY_MS = 5 * 60_000;

async function ensureTick(): Promise<void> {
  if (!(await ext.alarms.get(TICK))) await ext.alarms.create(TICK, { periodInMinutes: 1 });
}

async function lock(): Promise<void> {
  await ext.storage.session.remove('keys');
  await capture.forgetAll();
  if (await ext.alarms.get(CLIP)) await clearClipboard();
}

async function tick(): Promise<void> {
  const s = (await ext.storage.session.get(null)) as SessionState;
  if (!s.auth) return;
  const { autoLockMinutes, server } = await loadSettings();
  const now = Date.now();
  if (s.keys && now - (s.lastUsed ?? 0) > autoLockMinutes * 60_000) await lock();
  // Keep the server session from timing out while unlocked, as an open web
  // vault does with its sync; and while locked too when a PIN can unlock,
  // which needs the session. It still ends at the server's
  // maximum lifetime, and when the browser closes (the token is in memory).
  const quick = (await ext.storage.session.get(QUICK_KEY))[QUICK_KEY] as Record<string, { pin?: unknown }> | undefined;
  const unlocked = !!(await ext.storage.session.get('keys')).keys;
  if (!unlocked && !quick?.[s.auth.email]?.pin) return;
  if (server && now - (s.lastPing ?? 0) > PING_EVERY_MS) {
    await ext.storage.session.set({ lastPing: now });
    const r = await fetch(server + '/api/v1/session', {
      headers: { Authorization: `Bearer ${s.auth.token}`, 'X-Passlatch-Client': 'extension' },
      credentials: 'omit',
      cache: 'no-store',
    }).catch(() => null);
    if (r?.status === 401) {
      await ext.storage.session.remove(['auth', 'keys']);
    }
  }
}

async function clearClipboard(): Promise<void> {
  await ext.alarms.clear(CLIP);
  if (typeof document !== 'undefined') {
    clearClipboardHere(); // Firefox: the background is a page
    return;
  }
  // Chrome: a service worker has no clipboard; an offscreen document does.
  const off = chrome.offscreen;
  if (!(await off.hasDocument?.())) {
    await off.createDocument({ url: 'offscreen.html', reasons: [off.Reason.CLIPBOARD], justification: 'Clear a copied password from the clipboard' });
  }
  await ext.runtime.sendMessage({ type: 'offscreen-clear' } satisfies Message).catch(() => undefined);
  await off.closeDocument().catch(() => undefined);
}

ext.runtime.onInstalled.addListener(() => void ensureTick());
ext.runtime.onStartup.addListener(() => void ensureTick());
void ensureTick();
void forgetLegacyPins();
void syncInline().catch(() => undefined);
ext.permissions.onRemoved.addListener(() => void syncInline().catch(() => undefined));
ext.permissions.onAdded.addListener(() => void syncInline().catch(() => undefined));
ext.tabs.onRemoved.addListener((tabId) => void capture.forget(tabId));

ext.alarms.onAlarm.addListener((a) => {
  if (a.name === TICK) void tick();
  else if (a.name === CLIP) void clearClipboard();
});

ext.idle.onStateChanged.addListener((state) => {
  if (state === 'locked') void lock();
});

const extBase = ext.runtime.getURL('');
/** One of the extension's own pages (popup, options, menu, save bar). */
const fromExtPage = (s: chrome.runtime.MessageSender) => typeof s.url === 'string' && s.url.startsWith(extBase);
/** The menu or save bar, framed in a tab. */
const fromFrame = (s: chrome.runtime.MessageSender, page: 'menu' | 'save') =>
  typeof s.url === 'string' && s.url.startsWith(ext.runtime.getURL(`${page}.html`)) && typeof s.tab?.id === 'number';
/** The in-page script, in the top frame of a web page. */
const fromPage = (s: chrome.runtime.MessageSender) => typeof s.tab?.id === 'number' && s.frameId === 0 && /^https?:/.test(s.url ?? '') && !fromExtPage(s);

async function onPage(msg: FromPage, s: chrome.runtime.MessageSender): Promise<unknown> {
  const { saveLogins, server } = await loadSettings();
  if (!saveLogins) return false;
  // Never offer to save the passlatch account itself.
  if (server && serverOrigin(s.url!) === server) return false;
  if (msg.type === 'inline-typed') {
    if (typeof msg.username !== 'string' || typeof msg.password !== 'string') return false;
    await capture.record(s.tab!.id!, s.url!, msg.username, msg.password);
    return true;
  }
  if (msg.type === 'inline-pending') return capture.shouldShow(s.tab!.id!);
  return false;
}

async function onFrame(msg: FromFrame, s: chrome.runtime.MessageSender): Promise<unknown> {
  const tabId = s.tab!.id!;
  if (msg.type === 'inline-whoami') {
    if (!fromFrame(s, 'menu') && !fromFrame(s, 'save')) return null;
    return { tabId, url: s.tab!.url ?? '' } satisfies WhoAmI;
  }
  // Only the save bar gets the typed password.
  if (!fromFrame(s, 'save')) return null;
  if (msg.type === 'inline-capture') return (await capture.take(tabId)) ?? null;
  if (msg.type === 'inline-capture-done') {
    const c = await capture.pending(tabId);
    if (c && msg.never === true) await capture.addNever(c.host);
    await capture.forget(tabId);
    return true;
  }
  return null;
}

ext.runtime.onMessage.addListener((msg: Message | FromPage | FromFrame, sender, reply) => {
  if (sender.id !== ext.runtime.id) return;
  if (typeof msg?.type === 'string' && msg.type.startsWith('inline-')) {
    const work = fromPage(sender) ? onPage(msg as FromPage, sender) : typeof sender.tab?.id === 'number' && fromExtPage(sender) ? onFrame(msg as FromFrame, sender) : Promise.resolve(null);
    void work.then(reply, () => reply(null));
    return true; // reply comes later
  }
  // The rest only from the extension's own pages, never from a web page's
  // in-page script.
  if (!fromExtPage(sender)) return;
  if (msg.type === 'clipboard-copied') {
    // Alarms fire no sooner than 30 s in Chrome; shorter waits are rounded up.
    void ext.alarms.create(CLIP, { when: Date.now() + Math.max(msg.seconds, 30) * 1000 });
  } else if (msg.type === 'clipboard-clear') {
    void ext.alarms.get(CLIP).then((a) => (a ? clearClipboard() : undefined));
  }
});
