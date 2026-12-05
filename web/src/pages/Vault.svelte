<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { app } from '../lib/app/app.svelte';
  import { copyText } from '../lib/app/clipboard';
  import { view } from '../lib/app/view.svelte';
  import { prefs, savePrefs } from '../lib/prefs/prefs.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Modal from '../lib/ui/Modal.svelte';
  import Resizer from '../lib/ui/Resizer.svelte';
  import { applyFilter, byName, FILTER_LABELS, inFolder, search } from '../lib/vault/filter';
  import { vault } from '../lib/vault/store.svelte';
  import { folderPath } from '../lib/vault/types';
  import Settings from './Settings.svelte';
  import Details from './vault/Details.svelte';
  import Editor from './vault/Editor.svelte';
  import ItemList from './vault/ItemList.svelte';
  import Sidebar from './vault/Sidebar.svelte';
  import ImportZone from './settings/ImportZone.svelte';

  const SIDEBAR = { min: 200, max: 360, def: 240 };
  const DETAILS = { min: 280, max: 480, def: 360 };

  let dragging = $state(false);
  let mobile = $state(false);
  let shortcuts = $state(false);
  let searchInput: HTMLInputElement | undefined = $state();
  let sheet: HTMLDialogElement | undefined = $state();
  const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform);

  // "Ask for the master password to reveal or copy": one check unlocks it for 2 minutes.
  let askFor = $state<(() => void) | null>(null);
  let askPw = $state('');
  let askErr = $state<string | null>(null);
  let grantedUntil = 0;
  function guard(fn: () => void) {
    if (!prefs.askToReveal || Date.now() < grantedUntil) return fn();
    askPw = '';
    askErr = null;
    askFor = fn;
  }
  async function confirmAsk(e: SubmitEvent) {
    e.preventDefault();
    if (await app.verifyPassword(askPw)) {
      grantedUntil = Date.now() + 120_000;
      const fn = askFor;
      askFor = null;
      fn?.();
    } else askErr = 'That master password is wrong.';
    askPw = '';
  }

  const mq = typeof matchMedia !== 'undefined' ? matchMedia('(max-width: 767px)') : null;
  const onMq = () => (mobile = !!mq?.matches);
  onMount(() => {
    onMq();
    mq?.addEventListener('change', onMq);
    window.addEventListener('keydown', onKey);
  });
  onDestroy(() => {
    mq?.removeEventListener('change', onMq);
    window.removeEventListener('keydown', onKey);
    view.reset();
  });

  // ---- what the list shows ----
  const ctx = $derived({ favorites: vault.meta.favorites, userId: app.user?.id ?? '' });
  const searching = $derived(view.search.trim().length > 0);
  const shown = $derived.by(() => {
    if (searching) return search(vault.items, vault.meta.folders, view.search);
    let list = view.folderId ? inFolder(vault.items, vault.meta.folders, view.folderId) : view.tag ? vault.items.filter((i) => i.data.tags?.includes(view.tag!)) : applyFilter(vault.items, view.filter, ctx);
    if (view.filter !== 'recent' || view.folderId || view.tag) list = [...list].sort(byName);
    return list;
  });
  const crumb = $derived(
    view.settings
      ? { settings: true, text: { account: 'Account', security: 'Security', appearance: 'Appearance', clipboard: 'Clipboard and items', import: 'Import and export', people: 'People', admin: 'Admin' }[view.settings] }
      : { settings: false, text: searching ? 'Search' : view.folderId ? folderPath(vault.meta.folders, view.folderId).join(' / ') : view.tag ? `#${view.tag}` : FILTER_LABELS[view.filter] },
  );
  const listTitle = $derived(searching ? `Results for “${view.search.trim()}”` : crumb.text);
  const selected = $derived(view.selectedId ? vault.get(view.selectedId) ?? null : null);
  const paneOpen = $derived(!view.settings && (view.pane === 'new' || ((view.pane === 'details' || view.pane === 'edit') && !!selected)));

  $effect(() => {
    if (view.selectedId && !selected && view.pane !== 'new' && vault.ready) view.pane = null;
  });

  // Details as a bottom sheet on small screens.
  $effect(() => {
    if (!sheet) return;
    if (mobile && paneOpen && !sheet.open) sheet.showModal();
    if ((!mobile || !paneOpen) && sheet.open) sheet.close();
  });

  function setSidebar(w: number) {
    prefs.sidebarWidth = w;
    prefs.sidebarOpen = true;
    savePrefs();
  }
  function toggleSidebar() {
    if (mobile) view.drawer = !view.drawer;
    else {
      prefs.sidebarOpen = !prefs.sidebarOpen;
      savePrefs();
    }
  }

  function typing(t: EventTarget | null) {
    const el = t as HTMLElement | null;
    return !!el && (el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName));
  }

  function onKey(e: KeyboardEvent) {
    if (document.querySelector('dialog[open]:not(.sheet)') || app.screen !== 'vault') return;
    const mod = isMac ? e.metaKey : e.ctrlKey;
    if (mod && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      view.settings = null;
      searchInput?.focus();
      searchInput?.select();
      return;
    }
    if (typing(e.target) || view.settings || view.pane === 'edit' || view.pane === 'new') return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const i = shown.findIndex((x) => x.id === view.selectedId);
    switch (e.key) {
      case '/':
        e.preventDefault();
        searchInput?.focus();
        break;
      case 'ArrowDown':
      case 'ArrowUp': {
        e.preventDefault();
        const n = shown[Math.max(0, Math.min(shown.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
        if (n) {
          view.selectedId = n.id;
          if (view.pane === 'details' && !mobile) view.pane = 'details';
          document.querySelector<HTMLElement>(`[data-id="${n.id}"] .main`)?.focus();
        }
        break;
      }
      case 'Enter':
        if (view.selectedId) view.open(view.selectedId);
        break;
      case 'Escape':
        if (view.pane) view.close();
        else if (view.search) view.search = '';
        break;
      case 'c':
        if (selected?.data.password) guard(() => copyText(selected.data.password!, 'Password copied'));
        break;
      case 'u':
        if (selected?.data.username) copyText(selected.data.username, 'Username copied', false);
        break;
      case '?':
        shortcuts = true;
        break;
    }
  }

  function searchKey(e: KeyboardEvent) {
    if (e.key === 'Enter' && shown[0]) {
      e.preventDefault();
      view.open(shown[0].id);
    } else if (e.key === 'ArrowDown' && shown[0]) {
      e.preventDefault();
      view.selectedId = shown[0].id;
      document.querySelector<HTMLElement>(`[data-id="${shown[0].id}"] .main`)?.focus();
    } else if (e.key === 'Escape') {
      e.stopPropagation();
      view.search = '';
      searchInput?.blur();
    }
  }

  function newItem() {
    view.settings = null;
    view.pane = 'new';
    view.selectedId = null;
  }

  const sidebarOpen = $derived(mobile ? view.drawer : prefs.sidebarOpen);
</script>

<div class="shell" class:dragging class:mobile style:--sidebar={`${prefs.sidebarWidth}px`}>
  {#if mobile && view.drawer}
    <div class="backdrop" role="presentation" onclick={() => (view.drawer = false)}></div>
  {/if}
  <aside class="sidebar" class:closed={!sidebarOpen} inert={!sidebarOpen} aria-label="Sidebar">
    <div class="sidebar-inner"><Sidebar /></div>
  </aside>
  {#if !mobile && sidebarOpen}
    <Resizer
      label="Resize sidebar"
      value={prefs.sidebarWidth}
      min={SIDEBAR.min}
      max={SIDEBAR.max}
      defaultValue={SIDEBAR.def}
      onresize={setSidebar}
      ondragging={(d) => (dragging = d)}
      oncollapse={() => {
        prefs.sidebarOpen = false;
        prefs.sidebarWidth = SIDEBAR.def;
        savePrefs();
      }}
    />
  {/if}

  <main class="panel" class:flush={!sidebarOpen || mobile}>
    <header class="top">
      <div class="left">
        <button class="icon-btn" aria-label={sidebarOpen ? 'Hide sidebar' : 'Show sidebar'} aria-expanded={sidebarOpen} onclick={toggleSidebar}><Icon name="sidebar" /></button>
        <h1>{crumb.settings ? 'Settings' : 'Passwords'}</h1>
        <span class="crumb">/ {crumb.text}</span>
      </div>
      {#if !view.settings}
        <div class="search" role="search">
          <Icon name="search" size={16} />
          <input bind:this={searchInput} bind:value={view.search} onkeydown={searchKey} placeholder="Search vault" aria-label="Search the whole vault" type="search" autocomplete="off" spellcheck="false" />
          {#if view.search}
            <button class="icon-btn sm" aria-label="Clear search" onclick={() => ((view.search = ''), searchInput?.focus())}><Icon name="x" size={14} /></button>
          {:else}
            <kbd>{isMac ? '⌘K' : 'Ctrl+K'}</kbd>
          {/if}
        </div>
        <div class="right"><button class="btn btn-primary new" onclick={newItem}><Icon name="plus" size={16} /><span>New</span></button></div>
      {/if}
    </header>

    <div class="body">
      {#if view.settings}
        <div class="settings scroll"><Settings /></div>
      {:else}
        <ItemList items={shown} title={listTitle} count={shown.length} {guard}>
          {#snippet empty()}
            {#if vault.items.length === 0 && vault.ready}
              <div class="welcome">
                <h2 class="display">Your vault is empty</h2>
                <p class="muted">Add your first password, or bring them over from your browser or another password manager.</p>
                <button class="btn btn-primary" onclick={newItem}><Icon name="plus" size={16} /> New password</button>
                <ImportZone compact />
              </div>
            {:else}
              <p class="muted">No items here.</p>
            {/if}
          {/snippet}
        </ItemList>
        {#if paneOpen && !mobile}
          <Resizer
            label="Resize details"
            value={prefs.detailsWidth}
            min={DETAILS.min}
            max={DETAILS.max}
            defaultValue={DETAILS.def}
            invert
            onresize={(w) => ((prefs.detailsWidth = w), savePrefs())}
            ondragging={(d) => (dragging = d)}
          />
          <section class="card details-card scroll" style:width={`${prefs.detailsWidth}px`} aria-label="Item details">
            {#if view.pane === 'new'}
              <Editor item={null} />
            {:else if view.pane === 'edit' && selected}
              {#key selected.id}<Editor item={selected} />{/key}
            {:else if selected}
              <Details item={selected} {guard} />
            {/if}
          </section>
        {/if}
      {/if}
      {#if vault.offline}<div class="offline">Offline · showing your last synced vault</div>{/if}
    </div>
  </main>
</div>

<dialog class="sheet" bind:this={sheet} aria-label="Item details" oncancel={(e) => (e.preventDefault(), view.close())}>
  {#if mobile && paneOpen}
    <div class="sheet-body scroll">
      {#if view.pane === 'new'}
        <Editor item={null} />
      {:else if view.pane === 'edit' && selected}
        <Editor item={selected} />
      {:else if selected}
        <Details item={selected} {guard} />
      {/if}
    </div>
  {/if}
</dialog>

<Modal bind:open={shortcuts} title="Keyboard shortcuts">
  <dl class="keys">
    {#each [[isMac ? '⌘ K' : 'Ctrl K', 'Search'], ['/', 'Search'], ['↑ ↓', 'Move the selection'], ['Enter', 'Open details'], ['c', 'Copy password'], ['u', 'Copy username'], ['Esc', 'Close details, clear search'], ['?', 'This list']] as [k, v] (k)}
      <div><dt><kbd>{k}</kbd></dt><dd>{v}</dd></div>
    {/each}
  </dl>
</Modal>

<Modal open={!!askFor} title="Confirm it’s you" onclose={() => (askFor = null)}>
  <form id="ask" onsubmit={confirmAsk} class="ask">
    <p class="muted">Enter your master password to reveal or copy secrets.</p>
    <!-- svelte-ignore a11y_autofocus -->
    <input class="input" type="password" bind:value={askPw} aria-label="Master password" autocomplete="current-password" autofocus />
    {#if askErr}<p class="error-text">{askErr}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (askFor = null)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="ask">Confirm</button>
  {/snippet}
</Modal>

<style>
  .shell {
    height: 100dvh;
    display: flex;
    overflow: hidden;
    background: var(--surface-2);
  }
  .shell.dragging,
  .shell.dragging * {
    cursor: col-resize !important;
    user-select: none;
    transition: none !important;
  }
  .sidebar {
    width: var(--sidebar);
    flex: none;
    overflow: hidden;
    transition: width 0.2s ease;
  }
  .sidebar.closed {
    width: 0;
  }
  .sidebar-inner {
    width: var(--sidebar);
    height: 100%;
  }
  .panel {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    margin: 8px 8px 8px 0;
    border: 1px solid var(--hairline);
    border-radius: 24px;
    background: var(--bg);
    overflow: hidden;
    position: relative;
  }
  .panel.flush {
    margin-left: 8px;
  }
  .top {
    display: flex;
    align-items: center;
    gap: 12px;
    min-height: 59px;
    padding: 10px 16px 10px 12px;
    border-bottom: 1px solid var(--hairline);
    flex: none;
  }
  .left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1 1 0;
  }
  h1 {
    font: 600 15px var(--font-body);
    white-space: nowrap;
  }
  .crumb {
    color: var(--muted);
    font-size: 15px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .search {
    flex: 0 1 560px;
    min-width: 120px;
    display: flex;
    align-items: center;
    gap: 8px;
    height: 38px;
    padding: 0 6px 0 14px;
    border-radius: 999px;
    background: var(--surface);
    border: 1px solid var(--hairline);
    color: var(--muted);
  }
  .search:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }
  .search input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: none;
    background: none;
    height: 100%;
    font-size: 13px;
    color: var(--text);
  }
  .search input::-webkit-search-cancel-button {
    display: none;
  }
  kbd {
    font: 500 11px var(--font-body);
    color: var(--muted);
    padding: 2px 7px;
    border-radius: 6px;
    border: 1px solid var(--hairline);
    background: var(--surface-2);
    margin-right: 6px;
    white-space: nowrap;
  }
  .new {
    flex: none;
  }
  .right {
    flex: 1 1 0;
    display: flex;
    justify-content: flex-end;
  }
  .mobile .right {
    flex: none;
  }
  .body {
    flex: 1;
    min-height: 0;
    display: flex;
    gap: 16px;
    padding: 16px;
    position: relative;
  }
  :global(.card) {
    background: var(--surface);
    border: 1px solid var(--hairline);
    border-radius: 24px;
  }
  .details-card {
    flex: none;
    padding: 22px 24px 24px;
    min-height: 0;
  }
  .settings {
    flex: 1;
    min-width: 0;
    margin: -16px;
    padding: 16px;
  }
  .welcome {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    max-width: 440px;
  }
  .welcome h2 {
    font-size: 26px;
  }
  .offline {
    position: absolute;
    bottom: 22px;
    left: 50%;
    transform: translateX(-50%);
    padding: 6px 14px;
    border-radius: 999px;
    background: var(--chip-on);
    color: var(--chip-on-text);
    font-size: 12px;
  }
  .sheet {
    width: 100vw;
    max-width: 100vw;
    max-height: 88dvh;
    margin: auto 0 0;
    padding: 0;
    border: 0;
    border-radius: 24px 24px 0 0;
    background: var(--surface);
    color: var(--text);
    box-shadow: var(--shadow-dialog);
  }
  .sheet::backdrop {
    background: rgba(0, 0, 0, 0.32);
    backdrop-filter: blur(6px);
  }
  .sheet-body {
    max-height: 88dvh;
    padding: 22px 24px 24px;
  }
  .keys {
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .keys div {
    display: flex;
    gap: 16px;
  }
  .keys dt {
    width: 90px;
  }
  .keys dd {
    margin: 0;
    color: var(--muted);
  }
  .ask {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  /* ---- small screens: off-canvas drawer, edge-to-edge panel ---- */
  .mobile .sidebar {
    position: fixed;
    inset: 0 auto 0 0;
    z-index: 50;
    width: min(300px, 86vw);
    background: var(--surface-2);
    transform: translateX(0);
    transition: transform 0.22s ease;
    box-shadow: 0 0 32px rgba(0, 0, 0, 0.25);
  }
  .mobile .sidebar.closed {
    width: min(300px, 86vw);
    transform: translateX(-100%);
    box-shadow: none;
  }
  .mobile .sidebar-inner {
    width: 100%;
  }
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 49;
    background: rgba(0, 0, 0, 0.32);
  }
  .mobile .panel {
    margin: 0;
    border: 0;
    border-radius: 0;
  }
  .mobile .top {
    gap: 8px;
    padding: 8px 10px;
  }
  .mobile h1,
  .mobile .crumb,
  .mobile kbd,
  .mobile .new span {
    display: none;
  }
  .mobile .left {
    flex: none;
  }
  .mobile .search {
    flex: 1;
  }
  .mobile .new {
    width: 38px;
    padding: 0;
  }
  .mobile .body {
    padding: 8px;
  }
  @media (max-width: 600px) {
    .details-card {
      padding: 16px;
      border-radius: 20px;
    }
  }
</style>
