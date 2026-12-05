<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import { vault } from '../../lib/vault/store.svelte';
  import type { VaultItem } from '../../lib/vault/types';
  import { ext } from '../lib/browser';
  import { copy } from '../lib/copy';
  import { itemsForPage, pageHost, search } from '../lib/match';
  import { session } from '../lib/session.svelte';
  import ItemView from './ItemView.svelte';
  import Tile from './Tile.svelte';

  let q = $state('');
  let page = $state<string | null>(null);
  let openId = $state<string | null>(null);

  onMount(() => {
    // activeTab: the current tab's address is readable while the popup is open.
    void ext.tabs
      .query({ active: true, currentWindow: true })
      .then((t) => (page = pageHost(t[0]?.url)))
      .catch(() => undefined);
  });

  const forPage = $derived(q ? [] : itemsForPage(vault.items, page));
  const list = $derived(search(vault.items, q));
  const opened = $derived(openId ? vault.get(openId) : undefined);

  function use(f: () => unknown) {
    void session.touch();
    f();
  }
</script>

{#snippet row(it: VaultItem)}
  <li>
    <button class="main" onclick={() => use(() => (openId = it.id))}>
      <Tile name={it.data.name} />
      <span class="txt">
        <span class="name">{it.data.name}</span>
        {#if it.data.username}<span class="sub muted">{it.data.username}</span>{/if}
      </span>
    </button>
    {#if it.data.username}
      <button class="icon-btn" aria-label={`Copy username for ${it.data.name}`} title="Copy username" onclick={() => use(() => copy(it.data.username!, 'Username', false))}><Icon name="user" size={16} /></button>
    {/if}
    {#if it.data.password}
      <button class="icon-btn" aria-label={`Copy password for ${it.data.name}`} title="Copy password" onclick={() => use(() => copy(it.data.password!, 'Password'))}><Icon name="key" size={16} /></button>
    {/if}
  </li>
{/snippet}

{#if opened}
  <ItemView item={opened} onback={() => (openId = null)} />
{:else}
  <div class="search">
    <Icon name="search" size={16} />
    <!-- svelte-ignore a11y_autofocus -->
    <input class="input" type="search" placeholder="Search your vault" aria-label="Search your vault" bind:value={q} autofocus />
  </div>
  <div class="lists scroll">
    {#if !vault.ready}
      <p class="muted pad">Loading your vault…</p>
    {:else}
      {#if forPage.length}
        <h2 class="eyebrow">On {page}</h2>
        <ul>{#each forPage as it (it.id)}{@render row(it)}{/each}</ul>
      {/if}
      <h2 class="eyebrow">{q ? 'Results' : 'All items'}</h2>
      {#if list.length}
        <ul>{#each list as it (it.id)}{@render row(it)}{/each}</ul>
      {:else}
        <p class="muted pad">{q ? 'Nothing matches.' : 'Your vault is empty.'}</p>
      {/if}
      {#if vault.offline}<p class="muted pad small">Offline: showing what this browser had.</p>{/if}
    {/if}
  </div>
{/if}

<style>
  .search {
    position: relative;
    display: flex;
    align-items: center;
    padding: 10px 12px 6px;
  }
  .search :global(svg) {
    position: absolute;
    left: 24px;
    color: var(--muted);
    pointer-events: none;
  }
  .search .input {
    padding-left: 34px;
    width: 100%;
  }
  .lists {
    flex: 1;
    overflow-y: auto;
    padding: 0 8px 10px;
  }
  h2 {
    margin: 12px 8px 4px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  li {
    display: flex;
    align-items: center;
    gap: 2px;
    border-radius: 12px;
    padding-right: 4px;
  }
  li:hover,
  li:focus-within {
    background: var(--hover);
  }
  .main {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 7px 8px;
    border: 0;
    background: none;
    color: inherit;
    font: inherit;
    text-align: left;
    cursor: pointer;
    border-radius: 12px;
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
    padding: 6px 8px;
    margin: 0;
    font-size: 13px;
  }
  .small {
    font-size: 12px;
  }
</style>
