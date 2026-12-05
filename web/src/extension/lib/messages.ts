// Messages from the popup to the background script.
export type Message =
  | { type: 'clipboard-copied'; seconds: number } // clear it later
  | { type: 'clipboard-clear' } // clear it now (on lock)
  | { type: 'offscreen-clear' }; // background to the Chrome offscreen page

/** What storage.session holds. In memory only: never written to disk. */
export interface SessionState {
  /** Signed in: the server session, and the wrapped keys to unlock with. */
  auth?: { token: string; email: string; userId: string; km: import('../../lib/api/client').KeyMaterial };
  /** Unlocked: the vault keys, base64. Removed on lock. */
  keys?: { vaultKey: string; secretKey: string; kemSeed?: string; sigSeed?: string };
  /** When the extension was last used, for auto-lock. */
  lastUsed?: number;
  lastPing?: number;
}
