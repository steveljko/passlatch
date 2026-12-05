// Auto-lock: after the configured idle time, and (if enabled) when the
// device sleeps or the page stays hidden for a minute.
import { prefs } from '../prefs/prefs.svelte';

const ACTIVITY = ['pointerdown', 'keydown', 'wheel', 'touchstart'] as const;
const TICK_MS = 5_000;
const HIDDEN_LOCK_MS = 60_000;
const SLEEP_GAP_MS = 30_000;

let lockFn: (() => void) | null = null;
let last = 0;
let lastTick = 0;
let hiddenAt = 0;
let timer: ReturnType<typeof setInterval> | null = null;

const touch = () => (last = Date.now());
const onVisibility = () => {
  hiddenAt = document.hidden ? Date.now() : 0;
};

function tick() {
  const now = Date.now();
  const slept = now - lastTick > SLEEP_GAP_MS;
  lastTick = now;
  if (prefs.lockOnSleep && (slept || (hiddenAt && now - hiddenAt > HIDDEN_LOCK_MS))) return lockFn?.();
  if (prefs.lockAfter > 0 && now - last > prefs.lockAfter * 1000) lockFn?.();
}

export function startAutoLock(lock: () => void): void {
  stopAutoLock();
  lockFn = lock;
  last = lastTick = Date.now();
  hiddenAt = 0;
  for (const e of ACTIVITY) window.addEventListener(e, touch, { passive: true, capture: true });
  document.addEventListener('visibilitychange', onVisibility);
  timer = setInterval(tick, TICK_MS);
}

export function stopAutoLock(): void {
  if (timer) clearInterval(timer);
  timer = null;
  lockFn = null;
  if (typeof window === 'undefined') return;
  for (const e of ACTIVITY) window.removeEventListener(e, touch, { capture: true });
  document.removeEventListener('visibilitychange', onVisibility);
}
