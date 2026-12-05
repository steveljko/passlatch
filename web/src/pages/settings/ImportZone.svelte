<script lang="ts">
  import { detect, importItems, needsPassword, parseFile, type FileKind } from '../../lib/import/import';
  import Icon from '../../lib/ui/Icon.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';

  let { compact = false }: { compact?: boolean } = $props();
  let over = $state(false);
  let busy = $state(false);
  let pending = $state<{ file: File; kind: FileKind } | null>(null);
  let password = $state('');
  let error = $state<string | null>(null);
  let input: HTMLInputElement | undefined = $state();

  async function take(file: File | undefined) {
    if (!file) return;
    error = null;
    const kind = await detect(file);
    if (kind === 'unknown') return toast.show('Choose a .csv, .kdbx or passlatch .json file');
    if (needsPassword(kind)) {
      password = '';
      pending = { file, kind };
      return;
    }
    await run(file, kind);
  }

  async function run(file: File, kind: FileKind, pw = '') {
    busy = true;
    error = null;
    try {
      const { items, skipped } = await parseFile(file, kind, pw);
      if (!items.length) throw new Error('No items found in that file.');
      const n = await importItems(items);
      pending = null;
      toast.show(`Imported ${n} item${n === 1 ? '' : 's'}${skipped ? ` · skipped ${skipped}` : ''}`);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Import failed.';
      if (!pending) toast.show(error);
    } finally {
      busy = false;
      if (input) input.value = '';
    }
  }
</script>

<div
  class="zone"
  class:over
  class:compact
  role="region"
  aria-label="Import passwords"
  ondragover={(e) => {
    e.preventDefault();
    over = true;
  }}
  ondragleave={() => (over = false)}
  ondrop={(e) => {
    e.preventDefault();
    over = false;
    void take(e.dataTransfer?.files[0]);
  }}
>
  <Icon name="upload" size={22} />
  <p><strong>{busy ? 'Importing…' : 'Drop a file to import'}</strong></p>
  <p class="muted">CSV from your browser or another manager, or a KeePass .kdbx file. Parsed and encrypted on this device.</p>
  <label class="btn btn-secondary">
    Choose file
    <input bind:this={input} class="visually-hidden" type="file" accept=".csv,.kdbx,.json,text/csv" onchange={(e) => take((e.currentTarget as HTMLInputElement).files?.[0])} />
  </label>
</div>

<Modal open={!!pending} title={pending?.kind === 'kdbx' ? 'Open KeePass database' : 'Open passlatch export'} onclose={() => (pending = null)}>
  <form id="imp" class="f" onsubmit={(e) => (e.preventDefault(), pending && run(pending.file, pending.kind, password))}>
    <p class="muted">{pending?.file.name}</p>
    <!-- svelte-ignore a11y_autofocus -->
    <input class="input" type="password" bind:value={password} aria-label="File password" placeholder="Password for this file" autofocus />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (pending = null)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="imp" disabled={busy}>{busy ? 'Importing…' : 'Import'}</button>
  {/snippet}
</Modal>

<style>
  .zone {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    padding: 28px 24px;
    border: 1.5px dashed var(--faint);
    border-radius: 24px;
    text-align: center;
    color: var(--muted);
    width: 100%;
  }
  .zone strong {
    color: var(--text);
  }
  .zone.over {
    border-color: var(--accent);
    background: var(--tint);
  }
  .zone.compact {
    padding: 20px;
    margin-top: 12px;
  }
  .zone p {
    font-size: 13px;
    max-width: 380px;
  }
  .f {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
</style>
