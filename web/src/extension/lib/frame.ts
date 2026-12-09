// For the menu and the save bar: extension pages framed inside a web page.
// They talk to the in-page script of their own tab (via the browser, never
// via the page) and ask it before acting on a click.
import { ext } from './browser';
import type { CheckResult, FromFrame, ToPage, Which, WhoAmI } from './inline-messages';

export const ask = <T>(m: FromFrame): Promise<T | null> => ext.runtime.sendMessage(m).then((r) => (r ?? null) as T | null, () => null);

/** The tab this frame is in, and its address, as the browser reports them. */
export const whoami = (): Promise<WhoAmI | null> => ask<WhoAmI>({ type: 'inline-whoami' });

export function toPage<T = unknown>(tabId: number, m: ToPage): Promise<T | undefined> {
  return ext.tabs.sendMessage(tabId, m, { frameId: 0 }).then(
    (r) => r as T,
    () => undefined,
  );
}

/** Tell the page how tall the frame's content is, whenever it changes. */
export function followSize(tabId: number, which: Which, el: HTMLElement): void {
  let last = 0;
  const send = () => {
    const h = Math.ceil(el.getBoundingClientRect().height);
    if (h && h !== last) {
      last = h;
      void toPage(tabId, { type: 'inline-size', which, height: h });
    }
  };
  new ResizeObserver(send).observe(el);
  send();
}

/**
 * Chrome can tell a frame whether it is really visible to you: not covered,
 * faded, filtered or transformed by the page around it (IntersectionObserver
 * v2). Elsewhere this always says yes and the in-page script's checks stand
 * alone.
 */
export function visibility(el: Element): () => boolean {
  let visible = false;
  try {
    const io = new IntersectionObserver((entries) => {
      const e = entries[entries.length - 1] as IntersectionObserverEntry & { isVisible?: boolean };
      visible = e.isVisible ?? e.isIntersecting;
    }, { trackVisibility: true, delay: 100 } as IntersectionObserverInit);
    io.observe(el);
    if (!('isVisible' in IntersectionObserverEntry.prototype)) return () => true;
  } catch {
    return () => true;
  }
  return () => visible;
}

/**
 * Whether a click on this frame can be acted on: null if so, else why not.
 * 'wait' (shown or moved a moment ago) gives no message: just click again.
 */
export async function clickProblem(tabId: number, which: Which, seen: () => boolean): Promise<string | null | 'wait'> {
  if (!seen()) return 'Something on the page covers passlatch. Close it or scroll, then try again.';
  const r = await toPage<CheckResult>(tabId, { type: 'inline-check', which });
  if (!r) return 'The page went away.';
  if (r.ok) return null;
  if (r.reason === 'wait') return 'wait';
  return r.reason === 'covered' ? 'The page changed how passlatch is shown, so it was not used. Try again.' : 'Closed.';
}
