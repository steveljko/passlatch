// libsodium (sumo build, for Argon2id and XChaCha20-Poly1305). Call
// initSodium() once before using sodium(); the app does it at start-up.
import _sodium from 'libsodium-wrappers-sumo';

let ready: Promise<void> | null = null;
let loaded = false;

export function initSodium(): Promise<void> {
  ready ??= _sodium.ready.then(() => {
    loaded = true;
  });
  return ready;
}

export function sodium(): typeof _sodium {
  if (!loaded) throw new Error('libsodium is not initialised');
  return _sodium;
}
