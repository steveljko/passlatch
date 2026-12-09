<script lang="ts">
  import { untrack } from 'svelte';
  import { view } from '../../lib/app/view.svelte';
  import { generate } from '../../lib/crypto/generator';
  import { prefs } from '../../lib/prefs/prefs.svelte';
  import FolderPicker from '../../lib/ui/FolderPicker.svelte';
  import Generator from '../../lib/ui/Generator.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import StrengthBar from '../../lib/ui/StrengthBar.svelte';
  import TagInput from '../../lib/ui/TagInput.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import { allTags } from '../../lib/vault/filter';
  import { ConflictError, vault } from '../../lib/vault/store.svelte';
  import { newItemData, type ItemData, type VaultItem } from '../../lib/vault/types';

  let { item }: { item: VaultItem | null } = $props();

  // A working copy; nothing changes in the vault until Save. The editor is
  // keyed by item id, so the item it started with is the one it edits.
  const start = untrack(() => item);
  const initial: ItemData = start
    ? (structuredClone($state.snapshot(start.data)) as ItemData)
    : newItemData({
        folderId: view.folderId,
        tags: view.tag ? [view.tag] : [],
        password: prefs.generateForNew ? generate(prefs.generator) : '',
      });
  // Items saved elsewhere (the extension, imports) may have no folder or
  // tags at all; the pickers bind to them, so give them their empty values.
  initial.folderId ??= null;
  initial.tags ??= [];
  let d = $state<ItemData>(initial);
  let base = $state(start?.version ?? 0);
  let show = $state(!start);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let genOpen = $state(false);
  let conflict = $state.raw<ConflictError | null>(null);
  let more = $state(!!(initial.totp || initial.expires));
  let nameInput: HTMLInputElement | undefined = $state();

  $effect(() => {
    nameInput?.focus();
  });

  const known = $derived(allTags(vault.items));

  function clean(x: ItemData): ItemData {
    const out: ItemData = { ...x, name: x.name.trim() };
    for (const k of ['username', 'password', 'url', 'notes', 'totp'] as const) if (!out[k]) delete out[k];
    if (!out.expires) delete out.expires;
    return out;
  }

  async function save(e?: SubmitEvent) {
    e?.preventDefault();
    error = null;
    if (!d.name.trim()) {
      error = 'Give it a name.';
      nameInput?.focus();
      return;
    }
    busy = true;
    try {
      if (item) {
        await vault.update(item.id, base, clean($state.snapshot(d) as ItemData));
        view.pane = 'details';
        toast.show('Saved');
      } else {
        const id = await vault.create(clean($state.snapshot(d) as ItemData));
        view.open(id);
        toast.show('Created');
      }
    } catch (err) {
      if (err instanceof ConflictError) conflict = err;
      else error = err instanceof Error ? err.message : 'Could not save.';
    } finally {
      busy = false;
    }
  }

  function keepMine() {
    if (!conflict?.theirs) return;
    base = conflict.theirs.version;
    conflict = null;
    void save();
  }
  function takeTheirs() {
    conflict = null;
    view.pane = 'details';
  }

  function cancel() {
    if (item) view.pane = 'details';
    else view.close();
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape' && !genOpen && !conflict) {
      e.stopPropagation();
      cancel();
    }
    if ((e.metaKey || e.ctrlKey) && e.key === 's') {
      e.preventDefault();
      void save();
    }
  }
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<form class="editor" onsubmit={save} onkeydown={key} novalidate>
  <header>
    <div class="ttl">
      <div class="eyebrow">{item ? 'Editing' : 'New password'}</div>
      <h2>{d.name || (item ? 'Untitled' : 'New item')}</h2>
    </div>
    <button type="button" class="icon-btn" aria-label="Cancel" onclick={cancel}><Icon name="x" /></button>
  </header>

  <div class="fields">
    <div>
      <label class="label" for="ed-name">Name</label>
      <input id="ed-name" class="input" bind:this={nameInput} bind:value={d.name} required aria-invalid={!!error && !d.name.trim()} />
    </div>
    <div>
      <label class="label" for="ed-user">Username or email</label>
      <input id="ed-user" class="input" bind:value={d.username} autocomplete="off" />
    </div>
    <div>
      <label class="label" for="ed-pw">Password</label>
      <div class="pw">
        <input id="ed-pw" class="input mono" type={show ? 'text' : 'password'} bind:value={d.password} autocomplete="new-password" spellcheck="false" />
        <button type="button" class="icon-btn" aria-label={show ? 'Hide password' : 'Show password'} onclick={() => (show = !show)}><Icon name={show ? 'eye-off' : 'eye'} /></button>
        <button type="button" class="gen" aria-label="Generate a password" title="Generate" onclick={() => (genOpen = true)}><Icon name="dice" /></button>
      </div>
      <div class="sb"><StrengthBar password={d.password ?? ''} showLabel /></div>
    </div>
    <div>
      <label class="label" for="ed-url">Website</label>
      <input id="ed-url" class="input" type="url" bind:value={d.url} placeholder="https://" autocomplete="off" />
    </div>
    {#if item?.permission !== 'edit'}
      <div>
        <label class="label" for="ed-folder">Folder</label>
        <FolderPicker id="ed-folder" bind:value={d.folderId as string | null} folders={vault.meta.folders} />
      </div>
    {/if}
    <div>
      <label class="label" for="ed-tags">Tags</label>
      <TagInput id="ed-tags" bind:tags={d.tags as string[]} {known} />
    </div>
    <div>
      <label class="label" for="ed-notes">Description</label>
      <textarea id="ed-notes" class="input" bind:value={d.notes} rows="4"></textarea>
    </div>
    {#if more}
      <div>
        <label class="label" for="ed-totp">One-time code secret</label>
        <input id="ed-totp" class="input mono" bind:value={d.totp} placeholder="Base32 secret or otpauth:// link" autocomplete="off" spellcheck="false" />
      </div>
      <div>
        <label class="label" for="ed-exp">Expires</label>
        <input id="ed-exp" class="input" type="date" bind:value={d.expires} />
      </div>
    {:else}
      <button type="button" class="link more" onclick={() => (more = true)}>Add one-time code or expiry date</button>
    {/if}
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </div>

  <footer>
    <button type="button" class="btn btn-secondary" onclick={cancel}>Cancel</button>
    <button type="submit" class="btn btn-primary" disabled={busy}>{busy ? 'Saving…' : item ? 'Save changes' : 'Create'}</button>
  </footer>
</form>

<Modal bind:open={genOpen} title="Generate password">
  <Generator
    onuse={(pw) => {
      d.password = pw;
      show = true;
      genOpen = false;
    }}
  />
</Modal>

<Modal open={!!conflict} title="Changed somewhere else" eyebrow="Conflict" onclose={() => (conflict = null)}>
  <p class="muted">Someone saved a newer version of this item while you were editing.</p>
  {#if conflict?.theirs}
    <div class="cmp">
      <div><div class="eyebrow">Theirs</div><strong>{conflict.theirs.data.name}</strong><span class="muted">{conflict.theirs.data.username}</span><span class="mono">{conflict.theirs.data.password ? '•'.repeat(Math.min(16, conflict.theirs.data.password.length)) : ''}</span></div>
      <div><div class="eyebrow">Yours</div><strong>{conflict.mine.name}</strong><span class="muted">{conflict.mine.username}</span><span class="mono">{conflict.mine.password ? '•'.repeat(Math.min(16, conflict.mine.password.length)) : ''}</span></div>
    </div>
  {/if}
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={takeTheirs}>Take theirs</button>
    <button class="btn btn-primary" onclick={keepMine} disabled={!conflict?.theirs}>Keep mine</button>
  {/snippet}
</Modal>

<style>
  .editor {
    display: flex;
    flex-direction: column;
    min-height: 100%;
  }
  header {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    margin-bottom: 18px;
  }
  .ttl {
    flex: 1;
    min-width: 0;
  }
  h2 {
    font-size: 20px;
    overflow-wrap: anywhere;
  }
  .fields {
    display: flex;
    flex-direction: column;
    gap: 14px;
    flex: 1;
  }
  .pw {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .gen {
    display: grid;
    place-items: center;
    width: 36px;
    height: 36px;
    flex: none;
    border-radius: 50%;
    background: var(--accent);
    color: #fff;
  }
  .sb {
    margin-top: 8px;
    padding: 0 4px;
  }
  .more {
    align-self: flex-start;
  }
  footer {
    position: sticky;
    bottom: -24px;
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin: 20px -24px -24px;
    padding: 14px 24px 20px;
    background: var(--surface);
    border-top: 1px solid var(--hairline);
  }
  .cmp {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin-top: 14px;
  }
  .cmp > div {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 14px;
    border-radius: 16px;
    background: var(--surface-2);
    font-size: 13px;
  }
</style>
