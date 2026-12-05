// Filters and global search over decrypted items (in memory only).
import { isWeak } from '../crypto/strength';
import { folderPath, folderSubtree, hostOf, type Folder, type VaultItem } from './types';

export type Filter = 'all' | 'favorites' | 'recent' | 'shared' | 'owned' | 'expired' | 'weak';

export const FILTER_LABELS: Record<Filter, string> = {
  all: 'All items',
  favorites: 'Favorites',
  recent: 'Recently modified',
  shared: 'Shared with me',
  owned: 'Owned by me',
  expired: 'Expired',
  weak: 'Weak passwords',
};

const RECENT_DAYS = 30;

export const isExpired = (it: VaultItem, now = Date.now()): boolean => !!it.data.expires && Date.parse(it.data.expires + 'T23:59:59') < now;

export function applyFilter(items: VaultItem[], f: Filter, ctx: { favorites: string[]; userId: string }): VaultItem[] {
  const now = Date.now();
  switch (f) {
    case 'all':
      return items;
    case 'favorites':
      return items.filter((i) => ctx.favorites.includes(i.id));
    case 'recent':
      return items.filter((i) => now - Date.parse(i.updatedAt) < RECENT_DAYS * 86400_000).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    case 'shared':
      return items.filter((i) => i.permission !== 'owner');
    case 'owned':
      return items.filter((i) => i.permission === 'owner');
    case 'expired':
      return items.filter((i) => isExpired(i, now));
    case 'weak':
      return items.filter((i) => isWeak(i.data.password));
  }
}

export function inFolder(items: VaultItem[], folders: Folder[], folderId: string): VaultItem[] {
  const ids = folderSubtree(folders, folderId);
  return items.filter((i) => i.data.folderId && ids.has(i.data.folderId));
}

/** Every word of the query must match somewhere: name, username, URL, tags, notes or folder name. */
export function search(items: VaultItem[], folders: Folder[], query: string): VaultItem[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return items;
  const scored: { it: VaultItem; score: number }[] = [];
  for (const it of items) {
    const d = it.data;
    const name = d.name.toLowerCase();
    const hay = [name, d.username, d.url, hostOf(d.url), ...(d.tags ?? []), d.notes, folderPath(folders, d.folderId).join(' / ')]
      .filter(Boolean)
      .join('\n')
      .toLowerCase();
    if (!words.every((w) => hay.includes(w))) continue;
    const q = words.join(' ');
    scored.push({ it, score: name === q ? 0 : name.startsWith(q) ? 1 : name.includes(q) ? 2 : 3 });
  }
  return scored.sort((a, b) => a.score - b.score || a.it.data.name.localeCompare(b.it.data.name)).map((s) => s.it);
}

export const byName = (a: VaultItem, b: VaultItem): number => a.data.name.localeCompare(b.data.name, undefined, { sensitivity: 'base' });

export function allTags(items: VaultItem[]): string[] {
  return [...new Set(items.flatMap((i) => i.data.tags ?? []))].sort();
}
