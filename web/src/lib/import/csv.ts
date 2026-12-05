// CSV import: browsers (Chrome, Firefox, Safari, Edge) and other managers
// (Bitwarden, 1Password, LastPass, KeePassXC). Parsed on the device.
import { normalizeTag, newItemData, type ItemData } from '../vault/types';

/** RFC 4180 parsing: quoted fields, doubled quotes, CRLF or LF. */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let quoted = false;
  const s = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quoted) {
      if (c === '"') {
        if (s[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(field);
      if (row.some((f) => f !== '')) rows.push(row);
      row = [];
      field = '';
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f !== '')) rows.push(row);
  return rows;
}

const COLUMNS: Record<keyof Pick<ItemData, 'name' | 'username' | 'password' | 'url' | 'notes' | 'totp'> | 'folder' | 'tags', string[]> = {
  name: ['name', 'title', 'account', 'item name'],
  username: ['username', 'login_username', 'login', 'user', 'email', 'user name', 'login name'],
  password: ['password', 'login_password', 'pass'],
  url: ['url', 'login_uri', 'website', 'web site', 'uri', 'origin', 'login url'],
  notes: ['notes', 'note', 'extra', 'comments', 'notesplain'],
  totp: ['totp', 'login_totp', 'otpauth', 'otp', 'one-time password', 'otp auth'],
  folder: ['folder', 'grouping', 'group', 'vault', 'path'],
  tags: ['tags', 'labels'],
};

export interface CsvImport {
  items: (ItemData & { folderPath?: string[] })[];
  skipped: number;
}

export function itemsFromCsv(text: string): CsvImport {
  const rows = parseCsv(text);
  if (rows.length < 2) return { items: [], skipped: 0 };
  const header = rows[0]!.map((h) => h.trim().toLowerCase());
  const col = (k: keyof typeof COLUMNS) => header.findIndex((h) => COLUMNS[k].includes(h));
  const idx = Object.fromEntries((Object.keys(COLUMNS) as (keyof typeof COLUMNS)[]).map((k) => [k, col(k)])) as Record<keyof typeof COLUMNS, number>;
  if (idx.password < 0 && idx.username < 0 && idx.url < 0) throw new Error('This CSV has no username, password or URL column.');
  const items: CsvImport['items'] = [];
  let skipped = 0;
  for (const r of rows.slice(1)) {
    const get = (k: keyof typeof COLUMNS) => (idx[k] >= 0 ? (r[idx[k]] ?? '').trim() : '');
    const url = get('url');
    let name = get('name');
    if (!name && url) {
      try {
        name = new URL(/^[a-z]+:/i.test(url) ? url : `https://${url}`).host.replace(/^www\./, '');
      } catch {
        name = url;
      }
    }
    if (!name && !get('password') && !get('username')) {
      skipped++;
      continue;
    }
    const folder = get('folder');
    items.push({
      ...newItemData({
        name: name || 'Imported item',
        username: get('username') || undefined,
        password: get('password') || undefined,
        url: url || undefined,
        notes: get('notes') || undefined,
        totp: get('totp') || undefined,
        tags: get('tags').split(/[,;]/).map(normalizeTag).filter(Boolean),
      }),
      ...(folder ? { folderPath: folder.split(/[/\\]/).map((p) => p.trim()).filter(Boolean) } : {}),
    });
  }
  return { items, skipped };
}

function cell(v: string | undefined): string {
  const s = v ?? '';
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function itemsToCsv(items: { data: ItemData; folder: string }[]): string {
  const head = ['name', 'url', 'username', 'password', 'notes', 'totp', 'folder', 'tags'];
  const lines = items.map(({ data: d, folder }) => [d.name, d.url, d.username, d.password, d.notes, d.totp, folder, (d.tags ?? []).join(',')].map(cell).join(','));
  return [head.join(','), ...lines].join('\r\n') + '\r\n';
}
