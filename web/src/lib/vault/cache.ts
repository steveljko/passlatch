// Offline cache in IndexedDB, one database per account. It holds exactly
// what the server holds (item ciphertext, wrapped keys, the sync cursor)
// and never anything decrypted, so the vault opens offline and the next
// sync only fetches changes.
import type { ApiItem, KeyMaterial } from '../api/client';
import { deleteDb, openDb, run } from '../idb';

const ITEMS = 'items';
const KV = 'kv';
const name = (userId: string) => `passlatch-cache-${userId}`;

export interface CachedAccount {
  userId: string;
  email: string;
  role: string;
  keys: KeyMaterial;
}

export class VaultCache {
  #db: Promise<IDBDatabase>;

  constructor(readonly userId: string) {
    this.#db = openDb(name(userId), 1, (d) => {
      d.createObjectStore(ITEMS, { keyPath: 'id' });
      d.createObjectStore(KV);
    });
  }

  async items(): Promise<ApiItem[]> {
    return run<ApiItem[]>(await this.#db, ITEMS, 'readonly', (t) => t.objectStore(ITEMS).getAll());
  }

  /** Apply a sync result in one transaction. */
  async apply(put: ApiItem[], remove: string[], cursor: string, reset: boolean): Promise<void> {
    await run(await this.#db, [ITEMS, KV], 'readwrite', (t) => {
      const s = t.objectStore(ITEMS);
      if (reset) s.clear();
      for (const id of remove) s.delete(id);
      for (const it of put) s.put(it);
      t.objectStore(KV).put(cursor, 'cursor');
    });
  }

  async get<T>(key: string): Promise<T | undefined> {
    return run<T | undefined>(await this.#db, KV, 'readonly', (t) => t.objectStore(KV).get(key));
  }

  async set(key: string, value: unknown): Promise<void> {
    await run(await this.#db, KV, 'readwrite', (t) => t.objectStore(KV).put(value, key));
  }

  async close(): Promise<void> {
    (await this.#db).close();
  }

  static async destroy(userId: string): Promise<void> {
    await deleteDb(name(userId));
  }
}
