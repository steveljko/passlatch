// The vault store: decrypted items in memory (runes), synced with
// GET /items?since=, encrypted on save and decrypted on load. Item keys
// live in crypto/session, never here. lock() drops everything.
import { api, ApiError, call, type ApiItem } from '../api/client';
import { fromBase64, toBase64 } from '../crypto/bytes';
import { decryptItem, encryptItem } from '../crypto/items';
import { keyId, safetyNumber } from '../crypto/fingerprint';
import { decodePublicBundle, generateItemKey, publicKeysOf, wrapItemKey, type PublicKeys } from '../crypto/keys';
import { keys } from '../crypto/session';
import { parseSharedWrap, sealItemKeyFor, unwrapItemKey, verifySharedWrap, type ShareSender } from '../crypto/sharing';
import { VaultCache } from './cache';
import { emptyMeta, folderSubtree, uuidv7, type AnyItemData, type Contact, type Folder, type ItemData, type MetaData, type Permission, type VaultItem } from './types';

export class ConflictError extends Error {
  constructor(
    readonly mine: ItemData,
    readonly theirs: VaultItem | null,
  ) {
    super('This item was changed somewhere else.');
    this.name = 'ConflictError';
  }
}

export interface AccessEntry {
  userId: string;
  email: string;
  permission: Permission;
}

const SYNC_EVERY_MS = 30_000;

class Vault {
  items = $state.raw<VaultItem[]>([]);
  meta = $state.raw<MetaData>(emptyMeta());
  ready = $state(false);
  syncing = $state(false);
  offline = $state(false);
  /** Items that failed to decrypt (shown as a warning, never silently dropped). */
  unreadable = $state(0);
  /** What was checked about each item shared with me, by item ID. */
  shareChecks = $state.raw<Record<string, ShareCheck>>({});

  #userId = '';
  #email = '';
  #cache: VaultCache | null = null;
  #rows = new Map<string, ApiItem>();
  #meta: { id: string; version: number } | null = null;
  #cursor: string | null = null;
  #timer: ReturnType<typeof setInterval> | null = null;
  #syncing: Promise<void> | null = null;
  /** Senders' keys as the server gives them, looked up once per email. */
  #senderKeys = new Map<string, Promise<{ userId: string; pub: PublicKeys } | null>>();
  #checking: Promise<void> | null = null;

  constructor() {
    keys.onLock(() => this.clear());
  }

  get email(): string {
    return this.#email;
  }

  /** Open the vault for a signed-in, unlocked account. */
  async open(userId: string, email: string, opts: { offlineCache?: boolean } = {}): Promise<void> {
    this.clear();
    this.#userId = userId;
    this.#email = email;
    if (opts.offlineCache !== false && typeof indexedDB !== 'undefined') {
      this.#cache = new VaultCache(userId);
      const rows = await this.#cache.items().catch(() => []);
      this.#cursor = (await this.#cache.get<string>('cursor').catch(() => undefined)) ?? null;
      for (const r of rows) this.#rows.set(r.id, r);
      this.#rebuild();
      if (rows.length) this.ready = true;
    }
    await this.sync().catch(() => undefined);
    this.ready = true;
    this.#timer = setInterval(() => void this.sync().catch(() => undefined), SYNC_EVERY_MS);
  }

  sync(): Promise<void> {
    return (this.#syncing ??= this.#sync().finally(() => (this.#syncing = null)));
  }

  async #sync(): Promise<void> {
    if (!keys.unlocked) return;
    this.syncing = true;
    try {
      const res = await call(api.GET('/items', { params: { query: this.#cursor ? { since: this.#cursor } : {} } }));
      this.offline = false;
      if (!keys.unlocked) return;
      if (res.reset) this.#rows.clear();
      for (const id of res.removed) this.#forget(id);
      const live: ApiItem[] = [];
      const gone: string[] = [...res.removed];
      for (const it of res.items) {
        if (it.deletedAt) {
          this.#forget(it.id);
          gone.push(it.id);
        } else {
          this.#rows.set(it.id, it);
          live.push(it);
        }
      }
      this.#cursor = res.cursor;
      this.#rebuild();
      await this.#cache?.apply(live, gone, res.cursor, res.reset).catch(() => undefined);
    } catch (err) {
      if (err instanceof ApiError && err.isNetwork) this.offline = true;
      throw err;
    } finally {
      this.syncing = false;
    }
  }

  #forget(id: string): void {
    this.#rows.delete(id);
    keys.dropItemKey(id);
  }

  #itemKey(row: ApiItem): Uint8Array {
    let k = keys.itemKey(row.id);
    if (!k) {
      k = unwrapItemKey(keys.vaultKey(), keys.privateKeys(), fromBase64(row.wrappedItemKey), row.id);
      keys.setItemKey(row.id, k);
    }
    return k;
  }

  #decrypt(row: ApiItem): AnyItemData {
    return decryptItem<AnyItemData>(this.#itemKey(row), row.id, row.version, fromBase64(row.nonce), fromBase64(row.ciphertext));
  }

  /** Re-derive the decrypted view from the ciphertext rows. */
  #rebuild(): void {
    if (!keys.unlocked) return;
    const items: VaultItem[] = [];
    let meta: MetaData | null = null;
    let unreadable = 0;
    this.#meta = null;
    const prev = new Map(this.items.map((i) => [i.id, i]));
    for (const row of this.#rows.values()) {
      const old = prev.get(row.id);
      if (old && old.version === row.version && old.permission === row.permission) {
        items.push(old);
        continue;
      }
      try {
        const d = this.#decrypt(row);
        if (d.kind === 'meta') {
          if (row.permission === 'owner' && (!this.#meta || row.version > this.#meta.version)) {
            meta = d;
            this.#meta = { id: row.id, version: row.version };
          }
          continue;
        }
        items.push(this.#view(row, d));
      } catch {
        unreadable++;
      }
    }
    this.items = items;
    this.meta = meta ?? emptyMeta();
    this.unreadable = unreadable;
    void this.#checkShares();
  }

  // ---- who shared what with me ----

  /**
   * Check the signature on every shared item's key: which email signed it,
   * whether that is the item's owner, and with which key. Runs after each
   * rebuild for wraps not yet checked.
   */
  #checkShares(): Promise<void> {
    return (this.#checking ??= this.#doCheckShares().finally(() => {
      this.#checking = null;
      // Rows that arrived meanwhile.
      if ([...this.#rows.values()].some((r) => this.#needsCheck(r))) void this.#checkShares();
    }));
  }

  /** Wait until every shared item present has been checked (as far as
   *  the server can be reached). */
  async checkShares(): Promise<void> {
    await this.#checkShares();
    while (this.#checking) await this.#checking;
  }

  #needsCheck(row: ApiItem): boolean {
    if (row.permission === 'owner' || !keys.unlocked) return false;
    const c = this.shareChecks[row.id];
    return !c || c.wrap !== row.wrappedItemKey;
  }

  async #doCheckShares(): Promise<void> {
    const priv = keys.privateKeys();
    const rows = [...this.#rows.values()].filter((r) => this.#needsCheck(r));
    if (!priv || !rows.length) return;
    const myKem = publicKeysOf(priv).kem;
    const next: Record<string, ShareCheck> = {};
    for (const row of rows) {
      const wrap = row.wrappedItemKey;
      let c: ShareCheck;
      try {
        const w = parseSharedWrap(fromBase64(wrap));
        if (!w.signed) {
          c = { wrap, sender: null, keyId: null, ok: true };
        } else {
          const email = w.email.toLowerCase();
          const sender = await this.#senderKey(email);
          if (sender === undefined) continue; // offline: try again later
          const ok = !!sender && w.email === email && sender.userId === row.ownerId && verifySharedWrap(w, row.id, myKem, sender.pub.sig);
          c = { wrap, sender: email, keyId: ok ? keyId(sender!.pub) : null, ok };
        }
      } catch {
        c = { wrap, sender: null, keyId: null, ok: false };
      }
      next[row.id] = c;
    }
    if (keys.unlocked && Object.keys(next).length) this.shareChecks = { ...this.shareChecks, ...next };
  }

  /** The sender's key, null if the server has none, undefined if it could not be asked. */
  async #senderKey(email: string): Promise<{ userId: string; pub: PublicKeys } | null | undefined> {
    let p = this.#senderKeys.get(email);
    if (!p) {
      p = this.lookup(email).then(
        (u) => (u.email?.toLowerCase() === email && u.userId && u.publicKey ? { userId: u.userId, pub: decodePublicBundle(fromBase64(u.publicKey)) } : null),
        (err: unknown) => {
          this.#senderKeys.delete(email);
          if (err instanceof ApiError && err.status === 404) return null;
          throw err;
        },
      );
      this.#senderKeys.set(email, p);
    }
    return p.catch(() => undefined);
  }

  /**
   * Who shared an item with me and how sure that is:
   *  - 'checking': not checked yet;
   *  - 'verified': signed with the key I compared the safety number of;
   *  - 'unverified': signed by the owner with the key the server gives
   *    for them, not compared yet;
   *  - 'unsigned': an older share, from before shares were signed;
   *  - 'invalid': a bad signature, signed by someone who is not the
   *    owner, or with a key other than the one pinned for them.
   * Undefined for my own items.
   */
  shareInfo(item: Pick<VaultItem, 'id' | 'permission'>): ShareInfo | undefined {
    if (item.permission === 'owner') return undefined;
    const c = this.shareChecks[item.id];
    const accepted = this.meta.accepted?.[item.id];
    const base = { accepted: accepted !== undefined };
    if (!c) return { ...base, sender: null, status: 'checking' };
    if (!c.ok) return { ...base, sender: c.sender, status: 'invalid' };
    if (!c.sender) return { ...base, sender: null, status: 'unsigned' };
    const pinned = this.meta.contacts?.[c.sender];
    if (pinned && pinned.keyId !== c.keyId) return { ...base, sender: c.sender, status: 'invalid' };
    return { ...base, sender: c.sender, status: pinned?.verified ? 'verified' : 'unverified' };
  }

  /**
   * Whether an item may be offered for filling and listed by the browser
   * extension: my own, or shared with me, accepted, and still from the
   * sender I accepted it from.
   */
  usable(item: VaultItem): boolean {
    if (item.permission === 'owner') return true;
    const info = this.shareInfo(item);
    const acceptedFrom = this.meta.accepted?.[item.id];
    if (!info || acceptedFrom === undefined) return false;
    if (info.status === 'verified' || info.status === 'unverified') return acceptedFrom === '' || info.sender === acceptedFrom;
    // Unsigned only if it was unsigned when accepted: once signed, a share
    // cannot go back to unsigned unnoticed.
    return info.status === 'unsigned' && acceptedFrom === '';
  }

  /** My items and the shared ones I accepted. */
  usableItems(): VaultItem[] {
    return this.items.filter((i) => this.usable(i));
  }

  /** Accept an item shared with me; pins the sender's key on first use. */
  async accept(item: VaultItem): Promise<void> {
    const info = this.shareInfo(item);
    if (!info || info.status === 'checking') throw new Error('Still checking who shared this. Try again in a moment.');
    if (info.status === 'invalid') throw new Error('This item cannot be accepted: who shared it could not be confirmed.');
    const contacts = { ...this.meta.contacts };
    const c = this.shareChecks[item.id];
    if (info.sender && c?.keyId && !contacts[info.sender]) {
      const sender = await this.#senderKey(info.sender);
      if (sender) contacts[info.sender] = { email: info.sender, userId: sender.userId, keyId: c.keyId, verified: false, at: new Date().toISOString() };
    }
    await this.saveMeta({ ...this.meta, contacts, accepted: { ...this.meta.accepted, [item.id]: info.sender ?? '' } });
  }

  #view(row: ApiItem, data: ItemData): VaultItem {
    return { id: row.id, ownerId: row.ownerId, version: row.version, permission: row.permission, createdAt: row.createdAt, updatedAt: row.updatedAt, data };
  }

  #store(row: ApiItem): void {
    this.#rows.set(row.id, row);
    void this.#cache?.apply([row], [], this.#cursor ?? '0', false).catch(() => undefined);
    this.#rebuild();
  }

  get(id: string): VaultItem | undefined {
    return this.items.find((i) => i.id === id);
  }

  async create(data: ItemData | MetaData): Promise<string> {
    const id = uuidv7();
    const itemKey = generateItemKey();
    const { ciphertext, nonce } = encryptItem(itemKey, id, 1, data);
    const row = await call(
      api.POST('/items', { body: { id, ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), wrappedItemKey: toBase64(wrapItemKey(keys.vaultKey(), itemKey, id)) } }),
    );
    keys.setItemKey(id, itemKey);
    this.#store(row);
    return id;
  }

  /** Import: many items in one all-or-nothing request per batch. */
  async createMany(list: ItemData[], batchSize = 500): Promise<number> {
    let n = 0;
    for (let i = 0; i < list.length; i += batchSize) {
      const prepared = list.slice(i, i + batchSize).map((data) => {
        const id = uuidv7();
        const itemKey = generateItemKey();
        const { ciphertext, nonce } = encryptItem(itemKey, id, 1, data);
        return { id, itemKey, body: { id, ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), wrappedItemKey: toBase64(wrapItemKey(keys.vaultKey(), itemKey, id)) } };
      });
      const res = await call(api.POST('/items/batch', { body: { items: prepared.map((p) => p.body) } }));
      prepared.forEach((p) => keys.setItemKey(p.id, p.itemKey));
      for (const row of res.items ?? []) this.#rows.set(row.id, row);
      await this.#cache?.apply(res.items ?? [], [], this.#cursor ?? '0', false).catch(() => undefined);
      n += prepared.length;
    }
    this.#rebuild();
    return n;
  }

  /** Save new contents on top of `baseVersion`. Throws ConflictError on 409. */
  async update(id: string, baseVersion: number, data: ItemData | MetaData): Promise<void> {
    const row = this.#rows.get(id);
    if (!row) throw new Error('unknown item');
    const { ciphertext, nonce } = encryptItem(this.#itemKey(row), id, baseVersion + 1, data);
    try {
      const updated = await call(api.PUT('/items/{id}', { params: { path: { id } }, body: { version: baseVersion, ciphertext: toBase64(ciphertext), nonce: toBase64(nonce) } }));
      this.#store(updated);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && data.kind === 'login') {
        throw new ConflictError(data, await this.#fetchOne(id));
      }
      throw err;
    }
  }

  async #fetchOne(id: string): Promise<VaultItem | null> {
    try {
      const row = await call(api.GET('/items/{id}', { params: { path: { id } } }));
      this.#store(row);
      return this.get(id) ?? null;
    } catch {
      return null;
    }
  }

  async remove(item: VaultItem): Promise<void> {
    await call(api.DELETE('/items/{id}', { params: { path: { id: item.id }, query: { version: item.version } } }));
    this.#forget(item.id);
    void this.#cache?.apply([], [item.id], this.#cursor ?? '0', false).catch(() => undefined);
    await this.saveMeta({ ...this.meta, favorites: this.meta.favorites.filter((f) => f !== item.id) }).catch(() => undefined);
    this.#rebuild();
  }

  async saveMeta(next: MetaData): Promise<void> {
    if (JSON.stringify(next) === JSON.stringify(this.meta) && this.#meta) return;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        if (this.#meta) await this.update(this.#meta.id, this.#meta.version, next);
        else await this.create(next);
        return;
      } catch (err) {
        // Another device changed the meta item: take its version and retry once.
        if (!(err instanceof ApiError && err.status === 409) || attempt > 0) throw err;
        await this.sync();
      }
    }
  }

  isFavorite(id: string): boolean {
    return this.meta.favorites.includes(id);
  }

  async toggleFavorite(id: string): Promise<void> {
    const favs = this.isFavorite(id) ? this.meta.favorites.filter((f) => f !== id) : [...this.meta.favorites, id];
    await this.saveMeta({ ...this.meta, favorites: favs });
  }

  async addFolder(name: string, parentId: string | null): Promise<Folder> {
    const f: Folder = { id: uuidv7(), name: name.trim() || 'New folder', parentId };
    await this.saveMeta({ ...this.meta, folders: [...this.meta.folders, f] });
    return f;
  }

  async renameFolder(id: string, name: string): Promise<void> {
    await this.saveMeta({ ...this.meta, folders: this.meta.folders.map((f) => (f.id === id ? { ...f, name: name.trim() || f.name } : f)) });
  }

  /** Delete a folder and its subfolders; their items move to no folder. */
  async deleteFolder(id: string): Promise<void> {
    const gone = folderSubtree(this.meta.folders, id);
    for (const it of this.items) if (it.permission !== 'read' && it.data.folderId && gone.has(it.data.folderId)) await this.update(it.id, it.version, { ...it.data, folderId: null });
    await this.saveMeta({ ...this.meta, folders: this.meta.folders.filter((f) => !gone.has(f.id)) });
  }

  async moveToFolder(ids: string[], folderId: string | null): Promise<void> {
    for (const id of ids) {
      const it = this.get(id);
      if (it && it.permission !== 'read' && (it.data.folderId ?? null) !== folderId) await this.update(it.id, it.version, { ...it.data, folderId });
    }
  }

  // ---- sharing (multi-user servers) ----

  async lookup(email: string) {
    return call(api.POST('/users/lookup', { body: { email } }));
  }

  /**
   * Someone to share with: their key as the server gives it, the safety
   * number to compare with them, and how it relates to the key pinned for
   * them: 'new' (never shared with), 'unverified' (pinned on first use),
   * 'verified', or 'changed' (the server now gives a different key).
   */
  async peer(email: string): Promise<Peer> {
    // Everything below uses the email that was asked for, never one the
    // server sends back.
    email = email.trim().toLowerCase();
    const u = await this.lookup(email);
    if (u.email?.toLowerCase() !== email) throw new Error('The server answered for a different person. Not sharing.');
    const pub = decodePublicBundle(fromBase64(u.publicKey!));
    const id = keyId(pub);
    const pinned = this.meta.contacts?.[email];
    const status: PeerStatus = !pinned ? 'new' : pinned.keyId !== id ? 'changed' : pinned.verified ? 'verified' : 'unverified';
    const me = keys.privateKeys();
    const safety = me ? safetyNumber({ email: this.#email, pub: publicKeysOf(me) }, { email, pub }) : [];
    return { userId: u.userId!, email, pub, keyId: id, status, safety };
  }

  /** Pin a person's current key; verified after comparing the safety number. */
  async pin(p: Peer, verified: boolean): Promise<void> {
    const contact: Contact = { email: p.email, userId: p.userId, keyId: p.keyId, verified, at: new Date().toISOString() };
    await this.saveMeta({ ...this.meta, contacts: { ...this.meta.contacts, [p.email.toLowerCase()]: contact } });
    p.status = verified ? 'verified' : 'unverified';
  }

  async unpin(email: string): Promise<void> {
    const { [email.toLowerCase()]: _gone, ...rest } = this.meta.contacts ?? {};
    void _gone;
    await this.saveMeta({ ...this.meta, contacts: rest });
  }

  /** The key to encrypt for: refuses a key that changed since it was pinned. */
  async #keyFor(email: string): Promise<{ userId: string; pub: PublicKeys }> {
    const p = await this.peer(email);
    if (p.status === 'changed') throw new KeyChanged(p);
    if (p.status === 'new') await this.pin(p, false); // trust on first use
    return p;
  }

  async accessList(id: string): Promise<AccessEntry[]> {
    const r = await call(api.GET('/items/{id}/access', { params: { path: { id } } }));
    return (r.access ?? []).map((a) => ({ userId: a.userId!, email: a.email ?? '', permission: a.permission! }));
  }

  /** Me, signing what I share. */
  #sender(): ShareSender {
    const priv = keys.privateKeys();
    if (!priv) throw new Error('Your sharing keys are not available on this device.');
    return { email: this.#email, priv };
  }

  async share(item: VaultItem, email: string, permission: 'edit' | 'read'): Promise<void> {
    const { userId, pub } = await this.#keyFor(email);
    const row = this.#rows.get(item.id)!;
    const wrapped = sealItemKeyFor(this.#sender(), pub, this.#itemKey(row), item.id);
    await call(api.POST('/items/{id}/access', { params: { path: { id: item.id } }, body: { userId, wrappedItemKey: toBase64(wrapped), permission } }));
    if (!item.data.ownerEmail) await this.update(item.id, item.version, { ...item.data, ownerEmail: this.#email }).catch(() => undefined);
  }

  async setPermission(id: string, userId: string, permission: 'edit' | 'read'): Promise<void> {
    await call(api.PATCH('/items/{id}/access/{userId}', { params: { path: { id, userId } }, body: { permission } }));
  }

  /** Revoke; with rotate, re-encrypt under a new key for everyone who keeps access. */
  async revoke(item: VaultItem, userId: string, rotate: boolean): Promise<void> {
    if (!rotate) {
      await call(api.DELETE('/items/{id}/access/{userId}', { params: { path: { id: item.id, userId } } }));
      if (userId === this.#userId) this.#forget(item.id);
      return this.sync();
    }
    const remaining = (await this.accessList(item.id)).filter((a) => a.userId !== userId && a.permission !== 'owner');
    await this.rotate(item, remaining);
  }

  async rotate(item: VaultItem, keep: AccessEntry[]): Promise<void> {
    const sender = this.#sender();
    const newKey = generateItemKey();
    const access: { userId: string; permission: Permission; wrappedItemKey: string }[] = [{ userId: this.#userId, permission: 'owner', wrappedItemKey: toBase64(wrapItemKey(keys.vaultKey(), newKey, item.id)) }];
    for (const a of keep) {
      const { pub } = await this.#keyFor(a.email); // a swapped key would get the new item key
      access.push({ userId: a.userId, permission: a.permission, wrappedItemKey: toBase64(sealItemKeyFor(sender, pub, newKey, item.id)) });
    }
    const { ciphertext, nonce } = encryptItem(newKey, item.id, item.version + 1, item.data);
    const row = await call(api.POST('/items/{id}/rotate', { params: { path: { id: item.id } }, body: { version: item.version, ciphertext: toBase64(ciphertext), nonce: toBase64(nonce), access } }));
    keys.setItemKey(item.id, newKey);
    this.#store(row);
  }

  /** Remove an item shared with me from my vault. */
  async leave(item: VaultItem): Promise<void> {
    await this.revoke(item, this.#userId, false);
    if (this.meta.accepted?.[item.id] !== undefined) {
      const { [item.id]: _gone, ...accepted } = this.meta.accepted;
      void _gone;
      await this.saveMeta({ ...this.meta, accepted }).catch(() => undefined);
    }
  }

  /** Lock or sign-out: drop decrypted items and stop syncing. */
  clear(): void {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
    void this.#cache?.close().catch(() => undefined);
    this.#cache = null;
    this.#rows.clear();
    this.#meta = null;
    this.#cursor = null;
    this.items = [];
    this.meta = emptyMeta();
    this.ready = false;
    this.unreadable = 0;
    this.shareChecks = {};
    this.#senderKeys.clear();
  }
}

export const vault = new Vault();

export type PeerStatus = 'new' | 'unverified' | 'verified' | 'changed';

/** The result of checking a shared item's key wrap (see shareInfo). */
export interface ShareCheck {
  /** The wrap that was checked; a new one (key rotation) is checked again. */
  wrap: string;
  /** The email that signed it, null for an unsigned wrap. */
  sender: string | null;
  /** keyId of the key it verified with. */
  keyId: string | null;
  ok: boolean;
}

export type ShareStatus = 'checking' | 'verified' | 'unverified' | 'unsigned' | 'invalid';

export interface ShareInfo {
  /** Who signed the share; null when that is not known. */
  sender: string | null;
  status: ShareStatus;
  accepted: boolean;
}

export interface Peer {
  userId: string;
  email: string;
  pub: PublicKeys;
  keyId: string;
  status: PeerStatus;
  /** 8 groups of 5 digits; the same on their side. */
  safety: string[];
}

/** The server gave a different key for someone than the one pinned for them. */
export class KeyChanged extends Error {
  constructor(readonly peer: Peer) {
    super(`${peer.email}'s key has changed. Compare the safety number with them before sharing.`);
  }
}
