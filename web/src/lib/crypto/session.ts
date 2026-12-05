// The one place key material lives while the vault is unlocked: the vault
// key, the Secret Key, the private key seeds and every item key, as
// Uint8Arrays. Never put these in component state, persistent stores or
// logs. lock() overwrites them all with zeros.
import { wipe } from './bytes';
import type { PrivateKeys } from './keys';

type Listener = () => void;

class KeySession {
  #vaultKey: Uint8Array | null = null;
  #secretKey: Uint8Array | null = null;
  #priv: PrivateKeys | null = null;
  #itemKeys = new Map<string, Uint8Array>();
  #onLock = new Set<Listener>();

  get unlocked(): boolean {
    return this.#vaultKey !== null;
  }

  set(k: { vaultKey: Uint8Array; secretKey: Uint8Array; priv: PrivateKeys | null }): void {
    this.lock(false);
    this.#vaultKey = k.vaultKey;
    this.#secretKey = k.secretKey;
    this.#priv = k.priv;
  }

  vaultKey(): Uint8Array {
    if (!this.#vaultKey) throw new Error('vault is locked');
    return this.#vaultKey;
  }

  secretKey(): Uint8Array {
    if (!this.#secretKey) throw new Error('vault is locked');
    return this.#secretKey;
  }

  privateKeys(): PrivateKeys | null {
    return this.#priv;
  }

  itemKey(id: string): Uint8Array | undefined {
    return this.#itemKeys.get(id);
  }

  setItemKey(id: string, key: Uint8Array): void {
    const old = this.#itemKeys.get(id);
    if (old && old !== key) wipe(old);
    this.#itemKeys.set(id, key);
  }

  dropItemKey(id: string): void {
    wipe(this.#itemKeys.get(id));
    this.#itemKeys.delete(id);
  }

  onLock(fn: Listener): () => void {
    this.#onLock.add(fn);
    return () => this.#onLock.delete(fn);
  }

  /** Wipe every key. Listeners drop decrypted data. */
  lock(notify = true): void {
    wipe(this.#vaultKey, this.#secretKey, this.#priv?.kemSeed, this.#priv?.sigSeed);
    for (const k of this.#itemKeys.values()) wipe(k);
    this.#itemKeys.clear();
    this.#vaultKey = this.#secretKey = null;
    this.#priv = null;
    if (notify) for (const fn of this.#onLock) fn();
  }
}

export const keys = new KeySession();
