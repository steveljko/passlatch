// What lives inside an item's ciphertext. The server never sees any of it.

export type Permission = 'owner' | 'edit' | 'read';

export interface CustomField {
  label: string;
  value: string;
  secret?: boolean;
}

/** A login, card or note: one encrypted JSON document per item. */
export interface ItemData {
  v: 1;
  kind: 'login';
  name: string;
  username?: string;
  password?: string;
  url?: string;
  notes?: string;
  folderId?: string | null;
  tags?: string[];
  /** base32 secret or otpauth:// URI */
  totp?: string;
  fields?: CustomField[];
  /** YYYY-MM-DD */
  expires?: string | null;
  /** Set by the owner, so people it is shared with can see who owns it. */
  ownerEmail?: string;
}

export interface Folder {
  id: string;
  name: string;
  parentId: string | null;
}

/**
 * One private item per account holds what is about the vault rather than
 * an item: folders, favourites and the display name. It is encrypted like
 * any other item, so the server cannot tell it apart.
 */
export interface MetaData {
  v: 1;
  kind: 'meta';
  displayName?: string;
  folders: Folder[];
  favorites: string[];
  /** Pinned sharing keys of other people, by email (see crypto/fingerprint).
   *  By email, not user ID: a server could pair an email with a new ID. */
  contacts?: Record<string, Contact>;
  /** Items shared with me that I accepted, by item ID: the sender's email
   *  as it was confirmed then, or '' for an older, unsigned share. Shared
   *  items stay out of autofill until accepted. */
  accepted?: Record<string, string>;
}

export interface Contact {
  email: string;
  userId: string;
  /** keyId of the public key first seen or last verified. */
  keyId: string;
  /** True once the safety number was compared with them. */
  verified: boolean;
  at: string;
}

export type AnyItemData = ItemData | MetaData;

export interface VaultItem {
  id: string;
  ownerId: string;
  version: number;
  permission: Permission;
  createdAt: string;
  updatedAt: string;
  data: ItemData;
}

export const emptyMeta = (): MetaData => ({ v: 1, kind: 'meta', folders: [], favorites: [] });

export function newItemData(partial: Partial<ItemData> = {}): ItemData {
  return { v: 1, kind: 'login', name: '', tags: [], ...partial };
}

/** Tags are stored lower case with dashes. */
export function normalizeTag(t: string): string {
  return t
    .trim()
    .toLowerCase()
    .replace(/[\s_]+/g, '-')
    .replace(/[^\p{L}\p{N}-]/gu, '')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 40);
}

/** Only http(s) URLs become links. */
export function safeHref(url: string | undefined): string | null {
  if (!url) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(url) ? url : `https://${url}`;
  try {
    const u = new URL(withScheme);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch {
    return null;
  }
}

export function hostOf(url: string | undefined): string {
  const h = safeHref(url);
  if (!h) return url ?? '';
  return new URL(h).host.replace(/^www\./, '');
}

/** UUIDv7: time-ordered, so new items sort last in the server's indexes. */
export function uuidv7(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  const ms = Date.now();
  for (let i = 0; i < 6; i++) b[i] = Math.floor(ms / 2 ** (8 * (5 - i))) & 0xff;
  b[6] = (b[6]! & 0x0f) | 0x70;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function folderPath(folders: Folder[], id: string | null | undefined): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  let f = folders.find((x) => x.id === id);
  while (f && !seen.has(f.id)) {
    seen.add(f.id);
    out.unshift(f.name);
    f = folders.find((x) => x.id === f!.parentId);
  }
  return out;
}

/** The folder and everything under it. */
export function folderSubtree(folders: Folder[], id: string): Set<string> {
  const out = new Set([id]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const f of folders) if (f.parentId && out.has(f.parentId) && !out.has(f.id)) {
      out.add(f.id);
      grew = true;
    }
  }
  return out;
}
