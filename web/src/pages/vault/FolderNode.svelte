<script lang="ts">
  import Self from './FolderNode.svelte';
  import { view } from '../../lib/app/view.svelte';
  import { prefs, savePrefs } from '../../lib/prefs/prefs.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Menu from '../../lib/ui/Menu.svelte';
  import { vault } from '../../lib/vault/store.svelte';
  import type { Folder } from '../../lib/vault/types';

  let { folder, depth, counts, onnew }: { folder: Folder; depth: number; counts: Record<string, number>; onnew: (parentId: string) => void } = $props();

  const children = $derived(vault.meta.folders.filter((f) => f.parentId === folder.id).sort((a, b) => a.name.localeCompare(b.name)));
  const open = $derived(prefs.openFolders.includes(folder.id));
  const active = $derived(view.folderId === folder.id && !view.settings);
  let menu = $state(false);
  let renaming = $state(false);
  let name = $state('');
  let dropping = $state(false);

  function setOpen(v: boolean) {
    prefs.openFolders = v ? [...prefs.openFolders, folder.id] : prefs.openFolders.filter((id) => id !== folder.id);
    savePrefs();
  }

  function click() {
    if (active && children.length) setOpen(!open);
    else {
      view.showFolder(folder.id);
      if (children.length && !open) setOpen(true);
    }
  }

  async function rename(e: SubmitEvent) {
    e.preventDefault();
    renaming = false;
    if (name.trim() && name !== folder.name) await vault.renameFolder(folder.id, name).catch(() => toast.show('Could not rename the folder'));
  }

  async function drop(e: DragEvent) {
    e.preventDefault();
    dropping = false;
    const id = e.dataTransfer?.getData('application/x-passlatch-item');
    if (!id) return;
    try {
      await vault.moveToFolder([id], folder.id);
      toast.show(`Moved to ${folder.name}`);
    } catch {
      toast.show('Could not move the item');
    }
  }
</script>

<li>
  <div class="row-wrap" class:dropping>
    {#if renaming}
      <form class="rename" onsubmit={rename} style:padding-left={`${10 + depth * 14}px`}>
        <!-- svelte-ignore a11y_autofocus -->
        <input class="input" bind:value={name} autofocus onblur={() => (renaming = false)} onkeydown={(e) => e.key === 'Escape' && (renaming = false)} aria-label="Folder name" />
      </form>
    {:else}
      <button
        type="button"
        class="nav-item folder"
        class:active
        style:padding-left={`${10 + depth * 14}px`}
        onclick={click}
        aria-current={active ? 'true' : undefined}
        aria-expanded={children.length ? open : undefined}
        ondragover={(e) => {
          e.preventDefault();
          dropping = true;
        }}
        ondragleave={() => (dropping = false)}
        ondrop={drop}
      >
        <Icon name={active ? 'folder-open' : 'folder'} />
        <span class="lbl">{folder.name}</span>
        <span class="count">{counts[folder.id] ?? 0}</span>
        {#if children.length}<span class="chev" class:open><Icon name="chevron" size={14} /></span>{/if}
      </button>
      <div class="more">
        <button type="button" class="icon-btn sm" aria-label={`Actions for ${folder.name}`} onclick={() => (menu = !menu)}><Icon name="more" size={15} /></button>
        <Menu bind:open={menu} align="right" label="Folder actions">
          <button role="menuitem" onclick={() => ((menu = false), onnew(folder.id))}><Icon name="plus" size={16} /> New subfolder</button>
          <button role="menuitem" onclick={() => ((menu = false), (name = folder.name), (renaming = true))}><Icon name="edit" size={16} /> Rename</button>
          <button
            role="menuitem"
            onclick={async () => {
              menu = false;
              if (view.folderId === folder.id) view.showFilter('all');
              await vault.deleteFolder(folder.id).catch(() => toast.show('Could not delete the folder'));
            }}><Icon name="trash" size={16} /> Delete folder</button
          >
        </Menu>
      </div>
    {/if}
  </div>
  {#if open && children.length}
    <ul class="tree" style:--guide={`${18 + depth * 14}px`}>
      {#each children as c (c.id)}
        <Self folder={c} depth={depth + 1} {counts} {onnew} />
      {/each}
    </ul>
  {/if}
</li>

<style>
  li {
    list-style: none;
  }
  .row-wrap {
    position: relative;
    border-radius: 8px;
  }
  .row-wrap.dropping {
    outline: 2px dashed var(--accent);
    outline-offset: -2px;
  }
  .folder .lbl {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    text-align: left;
  }
  .count {
    color: var(--faint);
    font-size: 12px;
    margin-left: auto;
  }
  .chev {
    display: grid;
    color: var(--faint);
    transition: transform 0.15s;
  }
  .chev.open {
    transform: rotate(90deg);
  }
  .more {
    position: absolute;
    right: 2px;
    top: 3px;
    opacity: 0;
  }
  .row-wrap:hover .more,
  .more:focus-within {
    opacity: 1;
  }
  .row-wrap:hover .count,
  .row-wrap:hover .chev {
    visibility: hidden;
  }
  .tree {
    position: relative;
    margin: 0;
    padding: 0;
  }
  .tree::before {
    content: '';
    position: absolute;
    left: var(--guide);
    top: 2px;
    bottom: 2px;
    width: 1px;
    background: var(--divider);
  }
  .rename .input {
    height: 30px;
  }
</style>
