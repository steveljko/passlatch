// Messages of the in-page features, between three parties:
//   - the in-page script (content script, top frame of a web page);
//   - the menu and save bar (extension pages, framed inside that page);
//   - the background script.
// Web pages can send none of these. The background checks who sent each
// one (in-page script or which extension page) before acting on it, and the
// in-page script never receives a password back.

export type Which = 'menu' | 'save';

/** In-page script to background. */
export type FromPage =
  | { type: 'inline-typed'; username: string; password: string }
  | { type: 'inline-pending' };

/** Menu or save bar to background. */
export type FromFrame =
  | { type: 'inline-whoami' }
  | { type: 'inline-capture' }
  | { type: 'inline-capture-done'; never: boolean };

/** Menu or save bar to the in-page script of their tab. */
export type ToPage =
  | { type: 'inline-size'; which: Which; height: number }
  | { type: 'inline-show'; which: Which }
  | { type: 'inline-close'; which: Which }
  | { type: 'inline-check'; which: Which };

export interface WhoAmI {
  tabId: number;
  url: string;
}

export interface CheckResult {
  ok: boolean;
  /** 'wait': shown or moved too recently to trust a click on it. */
  reason?: 'wait' | 'covered' | 'closed';
}
