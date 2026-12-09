<script lang="ts">
  import { copyText } from '../../lib/app/clipboard';
  import { view } from '../../lib/app/view.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Tile from '../../lib/ui/Tile.svelte';
  import { isExpired } from '../../lib/vault/filter';
  import { vault } from '../../lib/vault/store.svelte';
  import { isWeak } from '../../lib/crypto/strength';
  import { prefs } from '../../lib/prefs/prefs.svelte';
  import type { VaultItem } from '../../lib/vault/types';

  import type { Snippet } from 'svelte';
  let { items, title, count, guard, empty }: { items: VaultItem[]; title: string; count: number; guard: (fn: () => void) => void; empty?: Snippet } = $props();

  const fmt = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
  let list: HTMLUListElement | undefined = $state();

  // Brief check mark on the button that was used; the toast says the rest.
  let copied = $state<string | null>(null);
  let copiedTimer: ReturnType<typeof setTimeout> | undefined;
  function flash(key: string) {
    copied = key;
    clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => (copied = null), 1500);
  }
  function copyUser(it: VaultItem) {
    void copyText(it.data.username!, 'Username copied', false).then((ok) => ok && flash(`${it.id}:u`));
  }
  function copyPassword(it: VaultItem) {
    guard(() => void copyText(it.data.password!, 'Password copied').then((ok) => ok && flash(`${it.id}:p`)));
  }

  $effect(() => {
    const id = view.selectedId;
    if (!id || !list) return;
    list.querySelector<HTMLElement>(`[data-id="${id}"]`)?.scrollIntoView({ block: 'nearest' });
  });
</script>

<section class="card list-card" aria-label={title}>
  <div class="head">
    <h2 class="card-title">{title}</h2>
    <span class="faint">{count}</span>
  </div>
  {#if items.length}
    <ul class="rows scroll" bind:this={list} aria-label={title}>
      {#each items as it (it.id)}
        {@const selected = view.selectedId === it.id}
        <li data-id={it.id}>
          <div
            class="row"
            class:selected
            draggable={it.permission !== 'read'}
            ondragstart={(e) => e.dataTransfer?.setData('application/x-passlatch-item', it.id)}
            role="presentation"
          >
            <button class="main" aria-current={selected ? 'true' : undefined} onclick={() => view.open(it.id)} tabindex={selected || (!view.selectedId && it === items[0]) ? 0 : -1}>
              <Tile name={it.data.name} url={it.data.url} />
              <span class="text">
                <span class="name">
                  {it.data.name || 'Untitled'}
                  {#if prefs.highlightWeak && isExpired(it)}<span class="flag" title="Expired">expired</span>{:else if prefs.highlightWeak && isWeak(it.data.password)}<span class="flag" title="Weak password">weak</span>{/if}
                  {#if it.permission !== 'owner'}<Icon name="users" size={12} label="Shared with you" />{/if}
                  {#if it.permission !== 'owner' && !vault.usable(it)}<span class="flag" title="Shared with you: open it to accept or remove it">new</span>{/if}
                </span>
                <span class="user">{it.data.username || ' '}</span>
              </span>
              <span class="date">{fmt.format(new Date(it.updatedAt))}</span>
            </button>
            <span class="acts">
              {#if it.data.username}
                {@const done = copied === `${it.id}:u`}
                <button class="icon-btn sm" class:done title={done ? 'Copied' : 'Copy username'} aria-label={`Copy username for ${it.data.name}`} onclick={() => copyUser(it)}><Icon name={done ? 'check' : 'user'} size={15} /></button>
              {/if}
              {#if it.data.password}
                {@const done = copied === `${it.id}:p`}
                <button class="icon-btn sm" class:done title={done ? 'Copied' : 'Copy password'} aria-label={`Copy password for ${it.data.name}`} onclick={() => copyPassword(it)}><Icon name={done ? 'check' : 'key'} size={15} /></button>
              {/if}
            </span>
          </div>
        </li>
      {/each}
    </ul>
  {:else}
    <div class="empty">
      {#if empty && !view.search}{@render empty()}{:else}<p class="muted">{view.search ? 'Nothing matches your search.' : 'No items here.'}</p>{/if}
    </div>
  {/if}
</section>

<style>
  .list-card {
    display: flex;
    flex-direction: column;
    min-width: 0;
    flex: 1;
    padding: 0;
  }
  .head {
    display: flex;
    align-items: baseline;
    gap: 8px;
    padding: 16px 20px 8px;
  }
  .card-title {
    font: 500 13px var(--font-body);
    color: var(--muted);
    letter-spacing: 0;
  }
  .rows {
    list-style: none;
    margin: 0;
    padding: 0 8px 8px;
    flex: 1;
    min-height: 0;
  }
  .row {
    position: relative;
    display: flex;
    align-items: center;
    border-radius: var(--radius-row);
  }
  .row:hover {
    background: var(--hover);
  }
  .row.selected {
    background: color-mix(in srgb, var(--accent) 10%, transparent);
  }
  .main {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 12px;
    border-radius: var(--radius-row);
    text-align: left;
  }
  .main:focus-visible {
    outline-offset: -2px;
  }
  .text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .name {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    font-weight: 600;
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .name :global(svg) {
    color: var(--faint);
  }
  .user {
    font-size: 12px;
    color: var(--muted);
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .date {
    font-size: 12px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .flag {
    font-size: 11px;
    font-weight: 600;
    color: var(--accent-text);
    background: var(--tint);
    border-radius: 999px;
    padding: 0 6px;
  }
  .acts {
    position: absolute;
    right: 10px;
    display: none;
    gap: 2px;
  }
  .acts .icon-btn {
    color: var(--muted);
  }
  .acts .icon-btn:hover {
    color: var(--text);
    background: var(--surface);
  }
  .acts .done,
  .acts .done:hover {
    color: var(--accent-text);
  }
  .row:hover .acts,
  .row:focus-within .acts {
    display: flex;
  }
  .row:hover .date,
  .row:focus-within .date {
    visibility: hidden;
  }
  .empty {
    flex: 1;
    display: grid;
    place-items: center;
    align-content: center;
    gap: 12px;
    padding: 24px;
    text-align: center;
  }
</style>
