// Finding login fields on a page, for the in-page script. The same rules as
// the popup's Fill (fill.ts), which must stay self-contained, so they are
// written out again here: visible fields only, and never a search box.

/** Visible and usable: hidden fields are how pages catch autofill. */
export function visible(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly) return false;
  const r = el.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return false;
  if (typeof el.checkVisibility === 'function' && !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
  return !el.closest('[aria-hidden="true"], [hidden], [inert]');
}

const textLike = (el: HTMLInputElement) => ['text', 'email', 'tel', ''].includes(el.type) && el.getAttribute('type') !== 'hidden';

function isSearch(el: HTMLInputElement): boolean {
  if (el.type === 'search' || el.closest('[role="search"]')) return true;
  return /(^|[\s_-])(q|query|search)($|[\s_-])/i.test(`${el.name} ${el.id}`) || /search/i.test(el.placeholder);
}

/** A field that says it is for the username or email. */
function markedUser(el: HTMLInputElement): boolean {
  if (!textLike(el) || isSearch(el)) return false;
  return /username|email/.test(el.autocomplete) || el.type === 'email' || /user|email|login|identifier/i.test(`${el.name} ${el.id}`);
}

function inputsIn(scope: ParentNode): HTMLInputElement[] {
  return Array.from(scope.querySelectorAll<HTMLInputElement>('input')).filter(visible);
}

/** The scope a field belongs to: its form, or else the whole page. */
const scopeOf = (el: HTMLInputElement): ParentNode => el.form ?? el.ownerDocument;

/** The username field for a password field: one marked as such, or else the
 *  last text field before it in the same form. */
export function usernameFor(pw: HTMLInputElement): HTMLInputElement | undefined {
  const inputs = inputsIn(scopeOf(pw));
  const before = inputs.slice(0, Math.max(0, inputs.indexOf(pw))).filter((el) => textLike(el) && !isSearch(el));
  return before.find((el) => /username|email/.test(el.autocomplete)) ?? before[before.length - 1];
}

/** Whether to put the passlatch button in this field. */
export function isLoginField(el: EventTarget | null): el is HTMLInputElement {
  if (!(el instanceof HTMLInputElement) || !visible(el)) return false;
  if (el.type === 'password') return true;
  if (!textLike(el) || isSearch(el)) return false;
  const pw = inputsIn(scopeOf(el)).find((x) => x.type === 'password');
  return pw ? usernameFor(pw) === el : markedUser(el);
}

export interface Typed {
  username: string;
  password: string;
}

/**
 * What was typed into the login form around `from` (a form, a field or a
 * button), or into the page when it is not in a form. With several password
 * fields (sign-up, change password) it takes the new one.
 */
export function readTyped(from: Element | null, doc: Document = document): Typed {
  const form = from instanceof HTMLFormElement ? from : ((from as HTMLInputElement | null)?.form ?? from?.closest('form') ?? null);
  const inputs = inputsIn(form ?? doc);
  const pws = inputs.filter((el) => el.type === 'password' && el.value);
  let pw: HTMLInputElement | undefined;
  const fresh = pws.filter((el) => el.autocomplete === 'new-password');
  if (fresh.length) pw = fresh[0];
  else if (pws.length >= 2 && pws[pws.length - 1]!.value === pws[pws.length - 2]!.value) pw = pws[pws.length - 1];
  else pw = pws[0];
  const user = pw ? usernameFor(pws[0]!) : inputs.find(markedUser);
  return { username: user?.value.trim() ?? '', password: pw?.value ?? '' };
}

/** Whether the page still shows a password field: then sign-in did not go
 *  through (or there is another step), so it is too early to offer saving. */
export const showsPasswordField = (doc: Document = document): boolean => inputsIn(doc).some((el) => el.type === 'password');
