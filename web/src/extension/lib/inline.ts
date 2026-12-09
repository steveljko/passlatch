// Turning the in-page features on and off: the passlatch button in login
// fields and the offer to save logins. Both need a script on every site,
// so both need the browser's permission for all sites; the script is
// registered only while one of them is on and that permission is held.
import { ext } from './browser';
import { loadSettings, saveSettings, type Settings } from './settings';

declare const __EXT_TEST_HOSTS__: string[];

const SCRIPT_ID = 'passlatch-inline';

/** Where the in-page script runs. Test builds use only the test hosts. */
export const INLINE_ORIGINS: string[] = __EXT_TEST_HOSTS__.length ? __EXT_TEST_HOSTS__ : ['http://*/*', 'https://*/*'];

export type InlinePatch = Partial<Pick<Settings, 'inlineMenu' | 'saveLogins'>>;

export const hasInlineAccess = (): Promise<boolean> => ext.permissions.contains({ origins: INLINE_ORIGINS }).catch(() => false);

/**
 * Turn the features on or off. Turning one on asks for the permission, so
 * call it straight from a click: the request is the first thing it does.
 * Returns false when the permission was refused.
 */
export async function setInline(patch: InlinePatch): Promise<boolean> {
  if (patch.inlineMenu || patch.saveLogins) {
    const granted = await ext.permissions.request({ origins: INLINE_ORIGINS }).catch(() => false);
    if (!granted) return false;
  }
  await saveSettings(patch);
  await syncInline();
  return true;
}

/**
 * Register the script when a feature is on and the permission is held, and
 * unregister it otherwise. Run at startup and when permissions change.
 *
 * Turning both features off keeps the permission: removing "all sites"
 * would also take away the permission for the passlatch server. It can be
 * removed in the browser's extension settings.
 */
export async function syncInline(): Promise<void> {
  const s = await loadSettings();
  const want = (s.inlineMenu || s.saveLogins) && (await hasInlineAccess());
  const have = (await ext.scripting.getRegisteredContentScripts({ ids: [SCRIPT_ID] }).catch(() => [])).length > 0;
  if (want && !have) {
    await ext.scripting.registerContentScripts([
      { id: SCRIPT_ID, matches: INLINE_ORIGINS, js: ['inline.js'], runAt: 'document_idle', allFrames: false, persistAcrossSessions: true },
    ]);
  } else if (!want && have) {
    await ext.scripting.unregisterContentScripts({ ids: [SCRIPT_ID] });
  }
}
