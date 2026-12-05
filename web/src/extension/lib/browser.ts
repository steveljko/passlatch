// The WebExtension API: `browser` in Firefox, `chrome` in Chrome. Both
// return promises in Manifest V3, so one typed handle covers both.
export const ext: typeof chrome = (globalThis as unknown as { browser?: typeof chrome }).browser ?? globalThis.chrome;

export const isFirefox = typeof (globalThis as { browser?: unknown }).browser !== 'undefined';

/** What the server lists this device as. */
export const deviceName = (): string => (isFirefox ? 'Firefox extension' : 'Chrome extension');
