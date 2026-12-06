// The background script: auto-lock, locking with the screen, keeping an
// unlocked session alive, and clearing copied secrets after their time.
// It never sees a master password; it only removes keys from storage.
import { ext } from './lib/browser';
import { clearClipboardHere } from './lib/clear';
import type { Message, SessionState } from './lib/messages';
import { loadSettings } from './lib/settings';

const TICK = 'tick';
const CLIP = 'clipboard';
const PING_EVERY_MS = 5 * 60_000;

async function ensureTick(): Promise<void> {
  if (!(await ext.alarms.get(TICK))) await ext.alarms.create(TICK, { periodInMinutes: 1 });
}

async function lock(): Promise<void> {
  await ext.storage.session.remove('keys');
  if (await ext.alarms.get(CLIP)) await clearClipboard();
}

async function tick(): Promise<void> {
  const s = (await ext.storage.session.get(null)) as SessionState;
  if (!s.auth) return;
  const { autoLockMinutes, server } = await loadSettings();
  const now = Date.now();
  if (s.keys && now - (s.lastUsed ?? 0) > autoLockMinutes * 60_000) await lock();
  // Keep the server session from timing out while unlocked, as an open web
  // vault does with its sync; and while locked too when Touch ID or a PIN
  // can unlock, which need the session. It still ends at the server's
  // maximum lifetime, and when the browser closes (the token is in memory).
  const quick = ((await ext.storage.local.get('quickUnlock')).quickUnlock ?? {}) as Record<string, true>;
  const unlocked = !!(await ext.storage.session.get('keys')).keys;
  if (!unlocked && !quick[s.auth.email]) return;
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

ext.alarms.onAlarm.addListener((a) => {
  if (a.name === TICK) void tick();
  else if (a.name === CLIP) void clearClipboard();
});

ext.idle.onStateChanged.addListener((state) => {
  if (state === 'locked') void lock();
});

ext.runtime.onMessage.addListener((msg: Message, sender) => {
  if (sender.id !== ext.runtime.id) return;
  if (msg.type === 'clipboard-copied') {
    // Alarms fire no sooner than 30 s in Chrome; shorter waits are rounded up.
    void ext.alarms.create(CLIP, { when: Date.now() + Math.max(msg.seconds, 30) * 1000 });
  } else if (msg.type === 'clipboard-clear') {
    void ext.alarms.get(CLIP).then((a) => (a ? clearClipboard() : undefined));
  }
});
