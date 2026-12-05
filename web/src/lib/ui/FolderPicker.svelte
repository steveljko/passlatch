<script lang="ts">
  import { folderPath, type Folder } from '../vault/types';
  import Icon from './Icon.svelte';

  let { value = $bindable(null), folders, id }: { value: string | null; folders: Folder[]; id?: string } = $props();
  let open = $state(false);
  let up = $state(false);
  let q = $state('');
  let btn: HTMLButtonElement | undefined = $state();
  let search: HTMLInputElement | undefined = $state();

  const paths = $derived(folders.map((f) => ({ id: f.id, path: folderPath(folders, f.id).join(' / ') })).sort((a, b) => a.path.localeCompare(b.path)));
  const shown = $derived([{ id: null as string | null, path: 'No folder' }, ...paths].filter((p) => !q || p.path.toLowerCase().includes(q.toLowerCase())));
  const current = $derived(value ? folderPath(folders, value).join(' / ') || 'No folder' : 'No folder');

  function toggle() {
    if (!open && btn) up = window.innerHeight - btn.getBoundingClientRect().bottom < 300;
    open = !open;
    q = '';
    if (open) queueMicrotask(() => search?.focus());
  }
  function pick(v: string | null) {
    value = v;
    open = false;
    btn?.focus();
  }
  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      open = false;
      btn?.focus();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (shown[0]) pick(shown[0].id);
    }
  }
</script>

<div class="fp">
  <button {id} type="button" class="pill-btn" bind:this={btn} onclick={toggle} aria-haspopup="listbox" aria-expanded={open}>
    <Icon name="folder" size={15} />
    <span class="t">{current}</span>
    <Icon name="chevron-down" size={14} />
  </button>
  {#if open}
    <div class="scrim" role="presentation" onclick={() => (open = false)}></div>
    <div class="pop" class:up>
      <input class="input" bind:this={search} bind:value={q} onkeydown={key} placeholder="Search folders" aria-label="Search folders" />
      <ul class="scroll" role="listbox" aria-label="Folders">
        {#each shown as p (p.id)}
          <li role="option" aria-selected={p.id === value}>
            <button type="button" onclick={() => pick(p.id)}>
              <Icon name={p.id ? 'folder' : 'x'} size={14} />
              <span class="t">{p.path}</span>
              {#if p.id === value}<span class="check"><Icon name="check" size={14} /></span>{/if}
            </button>
          </li>
        {:else}
          <li class="none muted">No matching folder</li>
        {/each}
      </ul>
    </div>
  {/if}
</div>

<style>
  .fp {
    position: relative;
  }
  .pill-btn {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    max-width: 100%;
    height: 36px;
    padding: 0 14px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid var(--hairline);
    font-size: 13px;
  }
  .pill-btn :global(svg) {
    color: var(--muted);
  }
  .t {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 30;
  }
  .pop {
    position: absolute;
    z-index: 31;
    top: calc(100% + 6px);
    left: 0;
    width: min(340px, 80vw);
    padding: 8px;
    background: var(--raised);
    border: 1px solid var(--hairline);
    border-radius: 14px;
    box-shadow: var(--shadow-menu);
  }
  .pop.up {
    top: auto;
    bottom: calc(100% + 6px);
  }
  ul {
    list-style: none;
    margin: 6px 0 0;
    padding: 0;
    max-height: 240px;
  }
  li button {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    height: 32px;
    padding: 0 10px;
    border-radius: 8px;
    font-size: 13px;
    text-align: left;
  }
  li button:hover,
  li button:focus-visible {
    background: var(--surface-2);
  }
  li button :global(svg) {
    color: var(--muted);
  }
  .check {
    margin-left: auto;
    color: var(--accent);
  }
  .check :global(svg) {
    color: var(--accent);
  }
  .none {
    padding: 8px 10px;
    font-size: 13px;
  }
</style>
