// Which items belong to the page in the current tab.
import { safeHref, type VaultItem } from '../../lib/vault/types';

/** The host of a tab URL, only for http(s) pages. */
export function pageHost(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.hostname.toLowerCase() : null;
  } catch {
    return null;
  }
}

/** The host name an item is saved for, without port. */
export function itemHost(url: string | undefined): string {
  const h = safeHref(url);
  return h ? new URL(h).hostname.toLowerCase() : '';
}

const strip = (h: string) => h.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');

/**
 * Whether an item saved for itemHost fits a page on pageHost: the same host,
 * or the page is a subdomain of it (accounts.example.com fits example.com).
 * Never the other way round, and never a bare top-level name, so an item
 * for example.com never matches evil-example.com or com.
 */
export function hostMatches(itemHost: string, page: string): boolean {
  const a = strip(itemHost);
  const b = strip(page);
  if (!a || !b || (!a.includes('.') && a !== 'localhost')) return false;
  return b === a || b.endsWith('.' + a);
}

/** Whether an item is saved for exactly this host (www. aside), not only
 *  for a parent domain of it. */
export function sameHost(itemHost: string, page: string): boolean {
  const a = strip(itemHost);
  return !!a && a === strip(page);
}

/** Login items for the page, best match first. */
export function itemsForPage(items: VaultItem[], page: string | null): VaultItem[] {
  if (!page) return [];
  return items
    .filter((i) => hostMatches(itemHost(i.data.url), page))
    .sort((x, y) => strip(itemHost(y.data.url)).length - strip(itemHost(x.data.url)).length || x.data.name.localeCompare(y.data.name));
}

/** Search by name, username, URL and tags, like the web app. */
export function search(items: VaultItem[], q: string): VaultItem[] {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const hits = words.length
    ? items.filter((i) => {
        const hay = [i.data.name, i.data.username, i.data.url, ...(i.data.tags ?? [])].join(' ').toLowerCase();
        return words.every((w) => hay.includes(w));
      })
    : items;
  return [...hits].sort((x, y) => x.data.name.localeCompare(y.data.name));
}
