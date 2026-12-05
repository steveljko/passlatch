// Copy from the popup. The popup usually closes before a timer would fire,
// so the background script clears the clipboard later.
import { toast } from '../../lib/ui/toasts.svelte';
import { ext } from './browser';
import type { Message } from './messages';
import { loadSettings } from './settings';

export async function copy(value: string, what: string, secret = true): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    toast.show('Could not copy to the clipboard');
    return false;
  }
  const { clipboardSeconds } = await loadSettings();
  if (!secret || clipboardSeconds <= 0) {
    toast.show(`${what} copied`);
    return true;
  }
  await ext.runtime.sendMessage({ type: 'clipboard-copied', seconds: clipboardSeconds } satisfies Message).catch(() => undefined);
  toast.show(`${what} copied · clears in ${clipboardSeconds < 60 ? `${clipboardSeconds} s` : `${clipboardSeconds / 60} min`}`);
  return true;
}
