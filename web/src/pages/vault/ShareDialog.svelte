<script lang="ts">
  import { ApiError } from '../../lib/api/client';
  import Modal from '../../lib/ui/Modal.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import { vault } from '../../lib/vault/store.svelte';
  import type { VaultItem } from '../../lib/vault/types';

  let { open = $bindable(), item, onshared }: { open: boolean; item: VaultItem; onshared: () => void } = $props();
  let email = $state('');
  let permission = $state<'edit' | 'read'>('read');
  let error = $state<string | null>(null);
  let busy = $state(false);

  async function share(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    busy = true;
    try {
      await vault.share(item, email.trim().toLowerCase(), permission);
      toast.show(`Shared with ${email}`);
      onshared();
      open = false;
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) error = 'Nobody with that email has an account on this server.';
      else if (err instanceof ApiError && err.status === 409) error = 'It is already shared with them.';
      else error = err instanceof Error ? err.message : 'Could not share.';
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open title="Share item" eyebrow={item.data.name}>
  <form id="share-form" class="f" onsubmit={share}>
    <label class="label" for="share-email">Email</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="share-email" class="input" type="email" bind:value={email} autofocus required />
    <span class="label">Permission</span>
    <Segmented label="Permission" bind:value={permission} options={[{ value: 'read', label: 'Can read' }, { value: 'edit', label: 'Can edit' }]} />
    <p class="muted small">The item key is encrypted for their public key on this device. The server only passes it on.</p>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" type="button" onclick={() => (open = false)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="share-form" disabled={busy || !email}>{busy ? 'Sharing…' : 'Share'}</button>
  {/snippet}
</Modal>

<style>
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .small {
    font-size: 12px;
  }
</style>
