<script lang="ts">
  // The menu under a login field: this site's logins, one click to fill.
  import { onMount } from 'svelte';
  import { vault } from '../lib/vault/store.svelte';
  import type { VaultItem } from '../lib/vault/types';
  import { message } from './lib/errors';
  import { fillTab } from './lib/fill';
  import { clickProblem, followSize, toPage, visibility, whoami } from './lib/frame';
  import { itemsForPage, pageHost } from './lib/match';
  import { session } from './lib/session.svelte';
  import Tile from './ui/Tile.svelte';
  import Unlock from './ui/Unlock.svelte';

  let box: HTMLElement;
  let tab = $state<{ tabId: number; url: string } | null>(null);
  let note = $state<string | null>(null);
  let busy = $state(false);
  let seen = () => true;

  const host = $derived(pageHost(tab?.url));
  const items = $derived(vault.ready && host ? itemsForPage(vault.usableItems(), host) : []);

  onMount(() => {
    seen = visibility(box);
    void (async () => {
      tab = await whoami();
      if (!tab) return;
      followSize(tab.tabId, 'menu', box);
      await session.init();
    })();
  });

  const close = () => tab && void toPage(tab.tabId, { type: 'inline-close', which: 'menu' });

  async function pick(item: VaultItem) {
    if (!tab || busy) return;
    note = null;
    const problem = await clickProblem(tab.tabId, 'menu', seen);
    if (problem === 'wait') return;
    if (problem) {
      note = problem;
      return;
    }
    busy = true;
    try {
      void session.touch();
      const r = await fillTab(tab.tabId, tab.url, item);
      if (r.ok) close();
      else note = r.reason;
    } catch (err) {
      note = await message(err);
    } finally {
      busy = false;
    }
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape') close();
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    const rows = Array.from(box.querySelectorAll<HTMLButtonElement>('button.row'));
    if (!rows.length) return;
    e.preventDefault();
    const i = rows.indexOf(document.activeElement as HTMLButtonElement);
    rows[(i + (e.key === 'ArrowDown' ? 1 : rows.length - 1)) % rows.length]?.focus();
  }
</script>

<svelte:window onkeydown={onKey} />

<div class="menu" bind:this={box}>
  <header>
    <img src="./icons/icon-16.png" alt="" width="16" height="16" />
    <span class="title">passlatch</span>
    {#if host}<span class="host muted">{host}</span>{/if}
    <button class="x icon-btn" aria-label="Close" title="Close" onclick={close}>×</button>
  </header>
  {#if session.status === 'loading' || (session.status === 'open' && !vault.ready)}
    <p class="muted pad">Opening…</p>
  {:else if session.status === 'locked'}
    <div class="unlock"><Unlock embedded /></div>
  {:else if session.status === 'open'}
    {#if items.length}
      <ul role="list">
        {#each items as it (it.id)}
          <li>
            <button class="row" disabled={busy} onclick={() => pick(it)} aria-label={`Fill ${it.data.name}`}>
              <Tile name={it.data.name} />
              <span class="txt">
                <span class="name">{it.data.name}</span>
                {#if it.data.username}<span class="sub muted">{it.data.username}</span>{/if}
              </span>
            </button>
          </li>
        {/each}
      </ul>
    {:else}
      <p class="muted pad">No saved logins for {host ?? 'this page'}.</p>
    {/if}
  {:else}
    <p class="muted pad">Sign in with the passlatch button in the browser toolbar first.</p>
  {/if}
  {#if note}<p class="error-text pad" role="alert">{note}</p>{/if}
</div>

<style>
  .menu {
    display: flex;
    flex-direction: column;
  }
  header {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px 8px 8px 12px;
    border-bottom: 1px solid var(--divider);
    font-size: 13px;
  }
  .title {
    font-weight: 650;
  }
  .host {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .x {
    margin-left: auto;
    font-size: 18px;
    line-height: 1;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 4px;
    max-height: 280px;
    overflow-y: auto;
  }
  .row {
    all: unset;
    box-sizing: border-box;
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 7px 8px;
    border-radius: 8px;
    cursor: pointer;
  }
  .row:hover,
  .row:focus-visible {
    background: var(--hover);
  }
  .txt {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .name,
  .sub {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .name {
    font-size: 14px;
    font-weight: 550;
  }
  .sub {
    font-size: 12px;
  }
  .pad {
    margin: 0;
    padding: 12px;
    font-size: 13px;
  }
  .unlock {
    padding: 0 4px 4px;
  }
</style>
