import { describe, expect, it } from 'vitest';
import { applyFilter, inFolder, isExpired, search } from './filter';
import { newItemData, normalizeTag, safeHref, type Folder, type VaultItem } from './types';

const mk = (id: string, d: Partial<VaultItem['data']>, extra: Partial<VaultItem> = {}): VaultItem => ({
  id, ownerId: 'me', version: 1, permission: 'owner', createdAt: '2024-01-01T00:00:00Z', updatedAt: new Date().toISOString(), data: newItemData(d), ...extra,
});
const folders: Folder[] = [{ id: 'f1', name: 'Engineering', parentId: null }, { id: 'f2', name: 'Production', parentId: 'f1' }];
const items = [
  mk('a', { name: 'GitHub', username: 'octo', url: 'https://github.com', tags: ['dev'], password: 'gH7$kQ2!vLm9#xPw4zR8' }),
  mk('b', { name: 'AWS', folderId: 'f2', password: 'password', expires: '2000-01-01' }),
  mk('c', { name: 'Bank', notes: 'branch on main street', password: 'xY9!kL2#mN8$pQ4' }, { permission: 'read', ownerId: 'other' }),
];

describe('filters and search', () => {
  it('filters', () => {
    const ctx = { favorites: ['a'], userId: 'me' };
    expect(applyFilter(items, 'favorites', ctx).map((i) => i.id)).toEqual(['a']);
    expect(applyFilter(items, 'shared', ctx).map((i) => i.id)).toEqual(['c']);
    expect(applyFilter(items, 'owned', ctx).map((i) => i.id)).toEqual(['a', 'b']);
    expect(applyFilter(items, 'weak', ctx).map((i) => i.id)).toEqual(['b']);
    expect(applyFilter(items, 'expired', ctx).map((i) => i.id)).toEqual(['b']);
    expect(isExpired(items[0]!)).toBe(false);
  });
  it('includes subfolders', () => {
    expect(inFolder(items, folders, 'f1').map((i) => i.id)).toEqual(['b']);
  });
  it('searches names, usernames, urls, tags, notes and folder names', () => {
    expect(search(items, folders, 'git').map((i) => i.id)).toEqual(['a']);
    expect(search(items, folders, 'octo').map((i) => i.id)).toEqual(['a']);
    expect(search(items, folders, 'dev').map((i) => i.id)).toEqual(['a']);
    expect(search(items, folders, 'main street').map((i) => i.id)).toEqual(['c']);
    expect(search(items, folders, 'production').map((i) => i.id)).toEqual(['b']);
    expect(search(items, folders, 'nothing-here')).toEqual([]);
  });
  it('normalises tags and only links http(s) URLs', () => {
    expect(normalizeTag(' Two Factor_Auth! ')).toBe('two-factor-auth');
    expect(safeHref('example.com')).toBe('https://example.com/');
    expect(safeHref('javascript:alert(1)')).toBeNull();
    expect(safeHref('data:text/html,hi')).toBeNull();
  });
});
