// Copy a secret, say so, and clear the clipboard after the configured time.
//
// Browsers only let a focused page write to the clipboard. The timer usually
// fires while the user is pasting in another window, so a clear that the
// browser refuses waits until passlatch is focused again, and runs then.
import { prefs } from '../prefs/prefs.svelte';
import { toast } from '../ui/toasts.svelte';

let clearTimer: ReturnType<typeof setTimeout> | null = null;
/** The copied secret: waiting for its timer, or for focus to clear it. */
let secretValue: string | null = null;
/** True once the timer has fired and the clear is overdue. */
let due = false;

/** Copies value and shows a toast; resolves to false if it could not. */
export async function copyText(value: string, what = 'Copied', secret = true): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    toast.show('Could not copy to the clipboard');
    return false;
  }
  forget(); // whatever was copied before is no longer in the clipboard
  const after = prefs.clipboardClear;
  if (!secret || after <= 0) {
    toast.show(what);
    return true;
  }
  toast.show(`${what} · clears in ${after < 60 ? `${after} s` : `${after / 60} min`}`);
  secretValue = value;
  clearTimer = setTimeout(() => {
    clearTimer = null;
    due = true;
    void clearIfDue(false);
  }, after * 1000);
  return true;
}

/** Clears a copied secret now, without waiting for its timer (on lock). */
export async function clearClipboardNow(): Promise<void> {
  if (secretValue === null) return;
  if (clearTimer) clearTimeout(clearTimer);
  clearTimer = null;
  due = true;
  await clearIfDue(false);
}

function forget() {
  if (clearTimer) clearTimeout(clearTimer);
  clearTimer = null;
  secretValue = null;
  due = false;
}

async function clearIfDue(late: boolean): Promise<void> {
  const value = secretValue;
  if (!due || value === null) return;
  if (!document.hasFocus()) return; // the browser would refuse: wait for focus
  if (await stillHolds(value)) {
    try {
      await navigator.clipboard.writeText('');
    } catch {
      return; // lost focus meanwhile: try again on the next focus
    }
    if (late) toast.show('Clipboard cleared');
  }
  if (secretValue === value) forget();
}

/**
 * Whether the clipboard still holds value. It is read only when the browser
 * already allows that, so clearing never opens a permission prompt. When it
 * cannot be checked, assume it does: leaving a password behind is worse than
 * clearing something copied after it.
 */
async function stillHolds(value: string): Promise<boolean> {
  try {
    const p = await navigator.permissions.query({ name: 'clipboard-read' as PermissionName });
    if (p.state !== 'granted') return true;
    return (await navigator.clipboard.readText()) === value;
  } catch {
    return true;
  }
}

if (typeof window !== 'undefined') {
  const retry = () => void clearIfDue(true);
  window.addEventListener('focus', retry);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') retry();
  });
}
