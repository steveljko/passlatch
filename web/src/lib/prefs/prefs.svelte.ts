// Per-device preferences in localStorage. Nothing here is vault data.
import { DEFAULT_OPTIONS, type PasswordOptions } from '../crypto/generator';

export interface Prefs {
  theme: 'auto' | 'light' | 'dark';
  sidebarWidth: number;
  sidebarOpen: boolean;
  detailsWidth: number;
  groups: Record<string, boolean>;
  openFolders: string[];
  /** seconds */
  lockAfter: number;
  lockOnSleep: boolean;
  askToReveal: boolean;
  websiteIcons: boolean;
  highlightWeak: boolean;
  /** seconds, 0 = never */
  clipboardClear: number;
  generateForNew: boolean;
  generator: PasswordOptions;
}

export const DEFAULT_PREFS: Prefs = {
  theme: 'auto',
  sidebarWidth: 240,
  sidebarOpen: true,
  detailsWidth: 360,
  groups: { filters: true, folders: true, tags: true },
  openFolders: [],
  lockAfter: 300,
  lockOnSleep: true,
  askToReveal: false,
  websiteIcons: false,
  highlightWeak: true,
  clipboardClear: 30,
  generateForNew: true,
  generator: DEFAULT_OPTIONS,
};

const KEY = 'passlatch.prefs';

function load(): Prefs {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(KEY) : null;
    if (raw) return { ...DEFAULT_PREFS, ...(JSON.parse(raw) as Partial<Prefs>) };
  } catch {
    /* fall through */
  }
  return { ...DEFAULT_PREFS };
}

export const prefs = $state<Prefs>(load());

export function savePrefs(): void {
  try {
    localStorage.setItem(KEY, JSON.stringify($state.snapshot(prefs)));
  } catch {
    /* private mode */
  }
}

export function applyTheme(): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  // Switch every colour at once: otherwise elements with colour transitions
  // fade while the rest jumps, which flickers.
  root.classList.add('theme-switching');
  if (prefs.theme === 'auto') delete root.dataset.theme;
  else root.dataset.theme = prefs.theme;
  requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('theme-switching')));
}
