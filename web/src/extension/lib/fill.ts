// Fill a login form in the current tab, only when you ask (button, Enter).
// The popup checks the site first; fillPage checks it again inside the page,
// because the page may have navigated in between.
import { ext } from './browser';
import { hostMatches, itemHost, pageHost } from './match';
import type { VaultItem } from '../../lib/vault/types';
import { parseTotp, totp } from '../../lib/crypto/totp';

export type FillResult = { ok: true; filled: string[] } | { ok: false; reason: string };

declare const __EXT_TEST__: boolean;

/** The tab to fill: the one the popup was opened over. */
export async function targetTab(): Promise<chrome.tabs.Tab | undefined> {
  // Tests open the popup as a page, so they name the tab to fill.
  const forced = __EXT_TEST__ ? Number(new URLSearchParams(location.search).get('tab')) : NaN;
  if (forced) return ext.tabs.get(forced);
  return (await ext.tabs.query({ active: true, currentWindow: true }))[0];
}

export async function fill(item: VaultItem): Promise<FillResult> {
  const tab = await targetTab();
  return fillTab(tab?.id, tab?.url, item);
}

/** Fill tab, showing url, with item: only when the item is for that site. */
export async function fillTab(tabId: number | undefined, url: string | undefined, item: VaultItem): Promise<FillResult> {
  const page = pageHost(url);
  const host = itemHost(item.data.url);
  if (!tabId || !page) return { ok: false, reason: 'There is no web page to fill in this tab.' };
  if (!host || !hostMatches(host, page)) return { ok: false, reason: `This item is for ${host || 'no website'}, not ${page}.` };
  const itemUrl = new URL(item.data.url!.includes('://') ? item.data.url! : `https://${item.data.url}`);
  const cfg = item.data.totp ? parseTotp(item.data.totp) : null;
  const [res] = await ext.scripting.executeScript({
    target: { tabId },
    func: fillPage,
    args: [item.data.username ?? '', item.data.password ?? '', cfg ? totp(cfg).code : '', host, itemUrl.protocol],
  });
  return (res?.result as FillResult | undefined) ?? { ok: false, reason: 'The page could not be filled.' };
}

/**
 * Runs inside the page, so it must not use anything from outside itself.
 * Fills only visible, enabled fields in the top frame: never hidden ones,
 * which pages use to catch autofill.
 */
export function fillPage(user: string, pass: string, code: string, itemHost: string, itemProtocol: string): FillResult {
  const strip = (h: string) => h.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  const a = strip(itemHost);
  const b = strip(location.hostname);
  if (!(b === a || b.endsWith('.' + a))) return { ok: false, reason: 'The page changed to another site.' };
  if (location.protocol === 'http:' && itemProtocol === 'https:') {
    return { ok: false, reason: 'This page is not secure (http), but the item is saved for https. Not filled.' };
  }

  const visible = (el: HTMLInputElement) => {
    if (el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    if (typeof el.checkVisibility === 'function' && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    return !el.closest('[aria-hidden="true"], [hidden], [inert]');
  };
  const inputs = Array.from(document.querySelectorAll<HTMLInputElement>('input')).filter(visible);
  const textLike = (el: HTMLInputElement) => ['text', 'email', 'tel', ''].includes(el.type) && el.getAttribute('type') !== 'hidden';
  const set = (el: HTMLInputElement, value: string) => {
    el.focus();
    // The native setter, so frameworks that track the value see the change.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  const filled: string[] = [];
  const pw = inputs.find((el) => el.type === 'password');
  const codeField = inputs.find(
    (el) => el.autocomplete === 'one-time-code' || (textLike(el) && /otp|totp|2fa|mfa|one.?time|verification|auth.?code/i.test(`${el.name} ${el.id} ${el.placeholder}`)),
  );
  // The username: with a password field, one marked as such or else the last
  // text field before it in the same form. Without one (a first sign-in
  // step), only a field that says it is for the username or email, never
  // just any text field such as a search box.
  const marked = (el: HTMLInputElement) =>
    el !== codeField && (/username|email/.test(el.autocomplete) || el.type === 'email' || /user|email|login/i.test(`${el.name} ${el.id}`));
  let userField: HTMLInputElement | undefined;
  if (pw) {
    const before = inputs.slice(0, inputs.indexOf(pw)).filter((el) => !pw.form || el.form === pw.form);
    userField = before.find((el) => /username|email/.test(el.autocomplete)) ?? [...before].reverse().find((el) => textLike(el) && el !== codeField);
  } else {
    userField = inputs.find((el) => textLike(el) && marked(el));
  }

  if (userField && user) {
    set(userField, user);
    filled.push('username');
  }
  if (pw && pass) {
    set(pw, pass);
    filled.push('password');
  }
  if (!pw && codeField && code) {
    set(codeField, code);
    filled.push('one-time code');
  }
  if (!filled.length) return { ok: false, reason: 'No login fields found on this page.' };
  (pw ?? codeField ?? userField)?.focus();
  return { ok: true, filled };
}
