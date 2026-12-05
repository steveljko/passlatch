// Import (CSV, KeePass .kdbx, passlatch encrypted export) and export.
// Files are parsed and encrypted on the device.
import { decryptExport, encryptExport, isEncryptedExport, type EncryptedExport } from '../crypto/export';
import { slow } from '../crypto/slow';
import { vault } from '../vault/store.svelte';
import { folderPath, newItemData, normalizeTag, uuidv7, type Folder, type ItemData } from '../vault/types';
import { itemsFromCsv, itemsToCsv } from './csv';
import { readKdbx } from './kdbx';

type Incoming = ItemData & { folderPath?: string[] };

export type FileKind = 'csv' | 'kdbx' | 'passlatch' | 'unknown';

export async function detect(file: File): Promise<FileKind> {
  const head = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  if (head[0] === 0x03 && head[1] === 0xd9 && head[2] === 0xa2 && head[3] === 0x9a) return 'kdbx';
  if (/\.json$/i.test(file.name)) return 'passlatch';
  if (/\.csv$/i.test(file.name) || file.type === 'text/csv') return 'csv';
  return 'unknown';
}

export const needsPassword = (k: FileKind): boolean => k === 'kdbx' || k === 'passlatch';

export async function parseFile(file: File, kind: FileKind, password = ''): Promise<{ items: Incoming[]; skipped: number }> {
  if (kind === 'csv') return itemsFromCsv(await file.text());
  if (kind === 'kdbx') {
    const entries = await readKdbx(new Uint8Array(await file.arrayBuffer()), password, (a) => slow({ op: 'argon2-kdbx', ...a }));
    return {
      skipped: 0,
      items: entries.map((e) => ({
        ...newItemData({
          name: e.title || e.url || 'Imported item',
          username: e.username || undefined,
          password: e.password || undefined,
          url: e.url || undefined,
          notes: e.notes || undefined,
          totp: e.otp || undefined,
          tags: e.tags.map(normalizeTag).filter(Boolean),
          fields: e.fields.length ? e.fields : undefined,
        }),
        folderPath: e.groupPath,
      })),
    };
  }
  if (kind === 'passlatch') {
    const json = JSON.parse(await file.text()) as unknown;
    if (!isEncryptedExport(json)) throw new Error('This is not a passlatch export.');
    const data = await decryptExport<{ format: string; items: Incoming[] }>(password, json).catch(() => {
      throw new Error('Wrong password for this export.');
    });
    if (data.format !== 'passlatch-vault') throw new Error('Unsupported export contents.');
    return { items: data.items, skipped: 0 };
  }
  throw new Error('Choose a .csv, .kdbx or passlatch .json file.');
}

/** Create missing folders by path, then all items in batches. */
export async function importItems(items: Incoming[]): Promise<number> {
  const folders: Folder[] = [...vault.meta.folders];
  const byPath = new Map(folders.map((f) => [folderPath(folders, f.id).join('/').toLowerCase(), f.id]));
  const ensure = (path: string[]): string | null => {
    let parent: string | null = null;
    for (let i = 0; i < path.length; i++) {
      const key = path.slice(0, i + 1).join('/').toLowerCase();
      let id = byPath.get(key);
      if (!id) {
        id = uuidv7();
        folders.push({ id, name: path[i]!, parentId: parent });
        byPath.set(key, id);
      }
      parent = id;
    }
    return parent;
  };
  const prepared: ItemData[] = items.map(({ folderPath: p, ...d }) => ({ ...d, v: 1, kind: 'login', folderId: p?.length ? ensure(p) : null }));
  if (folders.length !== vault.meta.folders.length) await vault.saveMeta({ ...vault.meta, folders });
  return vault.createMany(prepared);
}

function plainItems() {
  return vault.items
    .filter((i) => i.permission === 'owner')
    .map((i) => {
      const { folderId, ownerEmail: _o, ...rest } = i.data;
      return { data: rest as ItemData, folder: folderPath(vault.meta.folders, folderId) };
    });
}

export async function exportEncrypted(password: string): Promise<EncryptedExport> {
  const items = plainItems().map(({ data, folder }) => ({ ...data, folderPath: folder }));
  return encryptExport(password, { format: 'passlatch-vault', exportedAt: new Date().toISOString(), items });
}

export function exportCsv(): string {
  return itemsToCsv(plainItems().map(({ data, folder }) => ({ data, folder: folder.join('/') })));
}

export function download(name: string, content: string | Uint8Array, type: string): void {
  const url = URL.createObjectURL(new Blob([content as BlobPart], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
