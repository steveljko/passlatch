// What the vault screen is showing. Not persisted (except via prefs).
import type { Filter } from '../vault/filter';

export type SettingsSection = 'account' | 'security' | 'appearance' | 'clipboard' | 'import' | 'people' | 'admin';
export type Pane = null | 'details' | 'edit' | 'new';

class View {
  filter = $state<Filter>('all');
  folderId = $state<string | null>(null);
  tag = $state<string | null>(null);
  search = $state('');
  selectedId = $state<string | null>(null);
  pane = $state<Pane>(null);
  settings = $state<SettingsSection | null>(null);
  drawer = $state(false);

  showFilter(f: Filter) {
    this.filter = f;
    this.folderId = null;
    this.tag = null;
    this.drawer = false;
  }
  showFolder(id: string) {
    this.folderId = id;
    this.tag = null;
    this.filter = 'all';
    this.drawer = false;
  }
  showTag(t: string) {
    this.tag = t;
    this.folderId = null;
    this.filter = 'all';
    this.drawer = false;
  }
  open(id: string) {
    this.selectedId = id;
    this.pane = 'details';
  }
  close() {
    this.pane = null;
  }
  reset() {
    this.filter = 'all';
    this.folderId = this.tag = this.selectedId = null;
    this.search = '';
    this.pane = null;
    this.settings = null;
  }
}

export const view = new View();
