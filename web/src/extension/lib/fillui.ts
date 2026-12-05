// Fill from the popup and say what happened.
import { toast } from '../../lib/ui/toasts.svelte';
import type { VaultItem } from '../../lib/vault/types';
import { message } from './errors';
import { fill } from './fill';

declare const __EXT_TEST__: boolean;

export async function fillAndClose(item: VaultItem): Promise<void> {
  let r;
  try {
    r = await fill(item);
  } catch (err) {
    toast.show(/Cannot access|Missing host permission|cannot be scripted/i.test(String(err)) ? 'The extension cannot fill this page.' : await message(err), 5000);
    return;
  }
  if (!r.ok) {
    toast.show(r.reason, 5000);
    return;
  }
  toast.show(`Filled ${r.filled.join(' and ')}`);
  // Hand the page back, so you can press Enter there.
  if (!__EXT_TEST__) setTimeout(() => window.close(), 400);
}
