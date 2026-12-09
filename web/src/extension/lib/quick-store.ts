// Where PIN unlock keeps its records, for the background script as well as
// quick.ts, without pulling the crypto into the background.
import { deleteMetaPrefix } from '../../lib/crypto/device';
import { ext } from './browser';

/** storage.session key holding every account's PIN record, by email. */
export const QUICK_KEY = 'quick';

/**
 * Earlier versions kept the PIN-sealed keys on disk (IndexedDB) with a
 * flag in storage.local. Erase both; the background script runs this
 * whenever it starts.
 */
export async function forgetLegacyPins(): Promise<void> {
  await deleteMetaPrefix('quick:').catch(() => undefined);
  await ext.storage.local.remove('quickUnlock').catch(() => undefined);
}
