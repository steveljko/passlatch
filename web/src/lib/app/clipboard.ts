// Copy a secret, say so, and clear the clipboard after the configured time
// if it still holds that value.
import { prefs } from '../prefs/prefs.svelte';
import { toast } from '../ui/toasts.svelte';

let clearTimer: ReturnType<typeof setTimeout> | null = null;

export async function copyText(value: string, what = 'Copied', secret = true): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    toast.show('Could not copy to the clipboard');
    return;
  }
  const after = prefs.clipboardClear;
  if (!secret || after <= 0) {
    toast.show(what);
    return;
  }
  toast.show(`${what} · clears in ${after < 60 ? `${after} s` : `${after / 60} min`}`);
  if (clearTimer) clearTimeout(clearTimer);
  clearTimer = setTimeout(async () => {
    clearTimer = null;
    try {
      const now = await navigator.clipboard.readText();
      if (now !== value) return;
    } catch {
      // Cannot read it back (no permission or not focused): clear anyway.
    }
    await navigator.clipboard.writeText('').catch(() => undefined);
  }, after * 1000);
}
