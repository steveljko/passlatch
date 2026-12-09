// Extension settings, kept in storage.local. Nothing here is secret.
import { ext } from './browser';

export interface Settings {
  /** The passlatch server, e.g. https://vault.example.com. Empty until set. */
  server: string;
  /** Lock after this many minutes without using the extension. */
  autoLockMinutes: number;
  /** Clear a copied secret after this many seconds; 0 never. */
  clipboardSeconds: number;
  /** A passlatch button in login fields, with a menu of this site's logins. */
  inlineMenu: boolean;
  /** Offer to save a login after you sign in on a site. */
  saveLogins: boolean;
}

export const DEFAULTS: Settings = { server: '', autoLockMinutes: 15, clipboardSeconds: 30, inlineMenu: false, saveLogins: false };
export const AUTO_LOCK_CHOICES = [1, 5, 15, 60, 240];
export const CLIPBOARD_CHOICES = [30, 60, 120, 0];

export async function loadSettings(): Promise<Settings> {
  const r = await ext.storage.local.get('settings');
  return { ...DEFAULTS, ...((r.settings as Partial<Settings> | undefined) ?? {}) };
}

export async function saveSettings(patch: Partial<Settings>): Promise<Settings> {
  const next = { ...(await loadSettings()), ...patch };
  await ext.storage.local.set({ settings: next });
  return next;
}

/**
 * Normalise what the user typed into a server origin: scheme, host and
 * port, nothing else. Without a scheme it is https: plain http would send
 * the session token readable to anyone on the network. Returns null for
 * anything that is not http(s).
 */
export function serverOrigin(input: string): string | null {
  const s = input.trim();
  if (!s) return null;
  let u: URL;
  try {
    u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : `https://${s}`);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (u.username || u.password) return null;
  return u.origin;
}

/** Whether talking to origin is unencrypted on a network: http to
 *  anything but this computer itself. */
export function insecureOrigin(origin: string): boolean {
  const u = new URL(origin);
  if (u.protocol !== 'http:') return false;
  const h = u.hostname.replace(/^\[|\]$/g, '');
  return !(h === 'localhost' || h.endsWith('.localhost') || /^127\./.test(h) || h === '::1');
}

/** The match pattern for the host permission on a server origin. */
export function originPattern(origin: string): string {
  const u = new URL(origin);
  // Match patterns take no port: the permission covers the host on any port.
  return `${u.protocol}//${u.hostname}/*`;
}
