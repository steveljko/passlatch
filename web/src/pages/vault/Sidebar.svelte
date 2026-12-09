<script lang="ts">
  import { app } from '../../lib/app/app.svelte';
  import { view, type SettingsSection } from '../../lib/app/view.svelte';
  import { prefs, savePrefs, applyTheme } from '../../lib/prefs/prefs.svelte';
  import { applyFilter, FILTER_LABELS, allTags, type Filter } from '../../lib/vault/filter';
  import { vault } from '../../lib/vault/store.svelte';
  import Icon, { type IconName } from '../../lib/ui/Icon.svelte';
  import Menu from '../../lib/ui/Menu.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import FolderNode from './FolderNode.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';

  let accountMenu = $state(false);
  let newFolder = $state<{ parentId: string | null } | null>(null);
  let newName = $state('');

  const filters = $derived<{ f: Filter; icon: IconName; badge?: boolean }[]>([
    { f: 'all', icon: 'grid' },
    { f: 'favorites', icon: 'star' },
    { f: 'recent', icon: 'clock' },
    ...(app.multi ? [{ f: 'shared' as Filter, icon: 'users' as IconName }, { f: 'owned' as Filter, icon: 'user' as IconName }] : []),
    { f: 'expired', icon: 'history', badge: true },
    { f: 'weak', icon: 'alert', badge: true },
  ]);
  const ctx = $derived({ favorites: vault.meta.favorites, userId: app.user?.id ?? '' });
  const count = (f: Filter) => applyFilter(vault.items, f, ctx).length;
  const roots = $derived(vault.meta.folders.filter((f) => !f.parentId || !vault.meta.folders.some((p) => p.id === f.parentId)).sort((a, b) => a.name.localeCompare(b.name)));
  const tags = $derived(allTags(vault.items));
  const folderCounts = $derived.by(() => {
    const m: Record<string, number> = {};
    for (const it of vault.items) if (it.data.folderId) m[it.data.folderId] = (m[it.data.folderId] ?? 0) + 1;
    return m;
  });
  const name = $derived(vault.meta.displayName || app.user?.email?.split('@')[0] || '');
  const initials = $derived(name.split(/[\s._-]+/).map((p) => p[0]).join('').slice(0, 2).toUpperCase() || '?');

  const sections = $derived<{ id: SettingsSection; label: string; icon: IconName }[]>([
    { id: 'account', label: 'Account', icon: 'user' },
    { id: 'security', label: 'Security', icon: 'shield' },
    { id: 'appearance', label: 'Appearance', icon: 'palette' },
    { id: 'clipboard', label: 'Clipboard and items', icon: 'clipboard' },
    { id: 'import', label: 'Import and export', icon: 'upload' },
    ...(app.multi ? [{ id: 'people' as SettingsSection, label: 'People', icon: 'user' as IconName }] : []),
    ...(app.isAdmin ? [{ id: 'admin' as SettingsSection, label: 'Admin', icon: 'users' as IconName }] : []),
  ]);

  function toggleGroup(g: string) {
    prefs.groups = { ...prefs.groups, [g]: !(prefs.groups[g] ?? true) };
    savePrefs();
  }

  async function createFolder(e: SubmitEvent) {
    e.preventDefault();
    const parentId = newFolder?.parentId ?? null;
    newFolder = null;
    if (!newName.trim()) return;
    try {
      const f = await vault.addFolder(newName, parentId);
      if (parentId && !prefs.openFolders.includes(parentId)) prefs.openFolders = [...prefs.openFolders, parentId];
      savePrefs();
      view.showFolder(f.id);
    } catch {
      toast.show('Could not create the folder');
    }
    newName = '';
  }

  function startNewFolder(parentId: string | null) {
    newName = '';
    newFolder = { parentId };
    prefs.groups = { ...prefs.groups, folders: true };
    if (parentId && !prefs.openFolders.includes(parentId)) prefs.openFolders = [...prefs.openFolders, parentId];
  }
</script>

<div class="side">
  <div class="brand display">passlatch</div>

  {#if view.settings}
    <nav class="groups scroll from-right" aria-label="Settings">
      <button class="nav-item back" onclick={() => (view.settings = null)}><Icon name="arrowleft" /> Back to vault</button>
      <div class="group-head"><span>Settings</span></div>
      <ul>
        {#each sections as s (s.id)}
          <li>
            <button class="nav-item" class:active={view.settings === s.id} aria-current={view.settings === s.id ? 'page' : undefined} onclick={() => ((view.settings = s.id), (view.drawer = false))}>
              <Icon name={s.icon} /><span class="lbl">{s.label}</span>
            </button>
          </li>
        {/each}
      </ul>
    </nav>
  {:else}
    <nav class="groups scroll from-left" aria-label="Vault">
      <section>
        <div class="group-head">
          <button class="gh" onclick={() => toggleGroup('filters')} aria-expanded={prefs.groups.filters ?? true}>
            <span>Filters</span><span class="chev" class:open={prefs.groups.filters ?? true}><Icon name="chevron" size={12} /></span>
          </button>
        </div>
        {#if prefs.groups.filters ?? true}
          <ul>
            {#each filters as x (x.f)}
              {@const active = view.filter === x.f && !view.folderId && !view.tag && !view.search}
              <li>
                <button class="nav-item" class:active aria-current={active ? 'true' : undefined} onclick={() => view.showFilter(x.f)}>
                  <Icon name={x.icon} /><span class="lbl">{FILTER_LABELS[x.f]}</span>
                  {#if x.badge && prefs.highlightWeak}{@const n = count(x.f)}{#if n}<span class="badge">{n}</span>{/if}{/if}
                </button>
              </li>
            {/each}
          </ul>
        {/if}
      </section>

      <section>
        <div class="group-head">
          <button class="gh" onclick={() => toggleGroup('folders')} aria-expanded={prefs.groups.folders ?? true}>
            <span>Folders</span><span class="chev" class:open={prefs.groups.folders ?? true}><Icon name="chevron" size={12} /></span>
          </button>
          <button class="icon-btn sm add" aria-label="New folder" onclick={() => startNewFolder(null)}><Icon name="plus" size={14} /></button>
        </div>
        {#if prefs.groups.folders ?? true}
          <ul>
            {#if newFolder}
              <li>
                <form onsubmit={createFolder}>
                  <!-- svelte-ignore a11y_autofocus -->
                  <input class="input new-folder" bind:value={newName} placeholder={newFolder.parentId ? 'Subfolder name' : 'Folder name'} aria-label="New folder name" autofocus onblur={() => !newName && (newFolder = null)} onkeydown={(e) => e.key === 'Escape' && (newFolder = null)} />
                </form>
              </li>
            {/if}
            {#each roots as f (f.id)}
              <FolderNode folder={f} depth={0} counts={folderCounts} onnew={startNewFolder} />
            {:else}
              {#if !newFolder}<li class="empty">No folders yet</li>{/if}
            {/each}
          </ul>
        {/if}
      </section>

      {#if tags.length}
        <section>
          <div class="group-head">
            <button class="gh" onclick={() => toggleGroup('tags')} aria-expanded={prefs.groups.tags ?? true}>
              <span>Tags</span><span class="chev" class:open={prefs.groups.tags ?? true}><Icon name="chevron" size={12} /></span>
            </button>
          </div>
          {#if prefs.groups.tags ?? true}
            <ul>
              {#each tags as t (t)}
                <li>
                  <button class="nav-item" class:active={view.tag === t} onclick={() => view.showTag(t)}><Icon name="tag" /><span class="lbl">{t}</span></button>
                </li>
              {/each}
            </ul>
          {/if}
        </section>
      {/if}
    </nav>
  {/if}

  <div class="account">
    <button class="acct" onclick={() => (accountMenu = !accountMenu)} aria-haspopup="menu" aria-expanded={accountMenu} aria-label={`Account: ${name}`}>
      <span class="avatar" aria-hidden="true">{initials}</span>
      <span class="who"><span class="n">{name}</span></span>
      <Icon name="chevron-up" size={14} />
    </button>
    <Menu bind:open={accountMenu} up label="Account">
      <div class="theme">
        <span class="muted">Theme</span>
        <Segmented
          label="Theme"
          bind:value={prefs.theme}
          full
          options={[{ value: 'light', label: 'Light', icon: 'sun' }, { value: 'dark', label: 'Dark', icon: 'moon' }, { value: 'auto', label: 'Auto', icon: 'monitor' }]}
          onchange={() => (savePrefs(), applyTheme())}
        />
      </div>
      <hr />
      <button role="menuitem" onclick={() => ((accountMenu = false), (view.settings = 'account'), (view.pane = null), (view.drawer = false))}><Icon name="settings" size={16} /> Settings</button>
      <button role="menuitem" onclick={() => ((accountMenu = false), app.lock())}><Icon name="lock" size={16} /> Lock</button>
      <button role="menuitem" onclick={() => ((accountMenu = false), app.signOut())}><Icon name="logout" size={16} /> Sign out</button>
    </Menu>
  </div>
</div>

<style>
  .side {
    display: flex;
    flex-direction: column;
    height: 100%;
    padding: 18px 10px 10px 12px;
  }
  .brand {
    font-size: 20px;
    color: var(--accent);
    padding: 0 10px 14px;
  }
  .groups {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 14px;
    margin: 0 -6px;
    padding: 0 6px;
    animation: slide 280ms cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  .from-left {
    --from: -14px;
  }
  .from-right {
    --from: 14px;
  }
  @keyframes slide {
    from {
      opacity: 0;
      transform: translateX(var(--from));
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 24px;
    padding: 0 4px 0 10px;
    margin-bottom: 2px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .gh {
    display: flex;
    align-items: center;
    gap: 4px;
    text-transform: inherit;
    letter-spacing: inherit;
    font-weight: inherit;
  }
  .chev,
  .add {
    opacity: 0;
    transition: opacity 0.12s, transform 0.15s;
    display: grid;
  }
  .chev.open {
    transform: rotate(90deg);
  }
  section:hover .chev,
  section:hover .add,
  .gh:focus-visible .chev,
  .add:focus-visible {
    opacity: 1;
  }
  :global(.nav-item) {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 32px;
    padding: 0 10px;
    border-radius: 8px;
    color: var(--muted);
    font-weight: 500;
    font-size: 13px;
    transition: background 0.12s, color 0.12s;
  }
  :global(.nav-item:hover) {
    background: var(--hover);
    color: var(--text);
  }
  :global(.nav-item.active) {
    background: var(--raised);
    color: var(--text);
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08);
  }
  :global(.nav-item.active svg) {
    color: var(--accent);
  }
  .lbl {
    flex: 1;
    text-align: left;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .back {
    margin-bottom: 4px;
  }
  .empty {
    padding: 4px 10px;
    font-size: 12px;
    color: var(--muted);
  }
  .new-folder {
    height: 30px;
  }
  .account {
    position: relative;
    padding-top: 8px;
  }
  .acct {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 6px 8px;
    border-radius: 12px;
    color: var(--muted);
  }
  .acct:hover {
    background: var(--hover);
  }
  .avatar {
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border-radius: 50%;
    background: var(--chip-on);
    color: var(--chip-on-text);
    font-size: 11px;
    font-weight: 600;
    flex: none;
  }
  .who {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    text-align: left;
  }
  .who .n {
    color: var(--text);
    font-weight: 600;
    font-size: 13px;
  }
  .who span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .theme {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 4px 4px 2px;
    font-size: 12px;
  }
  .theme > span {
    padding-left: 6px;
  }
</style>
