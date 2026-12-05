// The clipboard is cleared even when the timer fires while passlatch is in
// the background (browsers refuse clipboard writes from unfocused pages).
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

let clip = '';
let focused = true;
let readGranted = false;
const win = new EventTarget();
const doc = Object.assign(new EventTarget(), { hasFocus: () => focused, visibilityState: 'visible' });
const notFocused = () => Promise.reject(new DOMException('Document is not focused.', 'NotAllowedError'));
const shown: string[] = [];

vi.stubGlobal('window', win);
vi.stubGlobal('document', doc);
vi.stubGlobal('navigator', {
  clipboard: {
    writeText: (t: string) => (focused ? ((clip = t), Promise.resolve()) : notFocused()),
    readText: () => (focused ? Promise.resolve(clip) : notFocused()),
  },
  permissions: { query: async () => ({ state: readGranted ? 'granted' : 'prompt' }) },
});
vi.mock('../ui/toasts.svelte', () => ({ toast: { show: (m: string) => shown.push(m) } }));
vi.mock('../prefs/prefs.svelte', () => ({ prefs: { clipboardClear: 30 } }));

let copyText: typeof import('./clipboard').copyText;
let clearClipboardNow: typeof import('./clipboard').clearClipboardNow;
beforeAll(async () => ({ copyText, clearClipboardNow } = await import('./clipboard')));

const tick = () => vi.advanceTimersByTimeAsync(0);

beforeEach(() => {
  vi.useFakeTimers();
  clip = '';
  focused = true;
  readGranted = false;
  shown.length = 0;
});
afterEach(() => vi.useRealTimers());

describe('clipboard clearing', () => {
  it('clears after the configured time', async () => {
    await copyText('hunter2', 'Password copied');
    expect(clip).toBe('hunter2');
    await vi.advanceTimersByTimeAsync(29_000);
    expect(clip).toBe('hunter2');
    await vi.advanceTimersByTimeAsync(1_000);
    expect(clip).toBe('');
  });

  it('clears when passlatch is focused again if it was in the background', async () => {
    await copyText('hunter2', 'Password copied');
    focused = false; // the user went to paste somewhere else
    await vi.advanceTimersByTimeAsync(31_000);
    expect(clip).toBe('hunter2');
    focused = true;
    win.dispatchEvent(new Event('focus'));
    await tick();
    expect(clip).toBe('');
    expect(shown).toContain('Clipboard cleared');
  });

  it('leaves something copied later alone when it can check', async () => {
    readGranted = true;
    await copyText('hunter2', 'Password copied');
    clip = 'copied elsewhere';
    await vi.advanceTimersByTimeAsync(30_000);
    expect(clip).toBe('copied elsewhere');
  });

  it('never reads the clipboard without permission (no prompt)', async () => {
    const read = vi.spyOn(navigator.clipboard, 'readText');
    await copyText('hunter2', 'Password copied');
    await vi.advanceTimersByTimeAsync(30_000);
    expect(read).not.toHaveBeenCalled();
    expect(clip).toBe('');
  });

  it('a non-secret copy cancels the pending clear of an earlier secret', async () => {
    await copyText('hunter2', 'Password copied');
    await copyText('https://example.com', 'Website copied', false);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(clip).toBe('https://example.com');
  });

  it('locking clears at once', async () => {
    await copyText('hunter2', 'Password copied');
    await clearClipboardNow();
    expect(clip).toBe('');
  });
});
