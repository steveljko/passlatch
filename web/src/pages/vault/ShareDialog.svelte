<script lang="ts">
  import { ApiError } from '../../lib/api/client';
  import Modal from '../../lib/ui/Modal.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import SafetyNumber from '../../lib/ui/SafetyNumber.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import { KeyChanged, vault, type Peer } from '../../lib/vault/store.svelte';
  import type { VaultItem } from '../../lib/vault/types';

  let { open = $bindable(), item, onshared }: { open: boolean; item: VaultItem; onshared: () => void } = $props();
  let email = $state('');
  let permission = $state<'edit' | 'read'>('read');
  let peer = $state<Peer | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);

  $effect(() => {
    if (!open) {
      peer = null;
      error = null;
    }
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    busy = true;
    try {
      if (!peer) {
        // Step 1: whose key is this? Show its safety number before sharing.
        peer = await vault.peer(email.trim().toLowerCase());
        return;
      }
      if (peer.status === 'changed') return;
      await vault.share(item, peer.email, permission);
      toast.show(`Shared with ${peer.email}`);
      onshared();
      open = false;
    } catch (err) {
      if (err instanceof KeyChanged) peer = err.peer;
      else if (err instanceof ApiError && err.status === 404) error = 'Nobody with that email has an account on this server.';
      else if (err instanceof ApiError && err.status === 409) error = 'It is already shared with them.';
      else error = err instanceof Error ? err.message : 'Could not share.';
    } finally {
      busy = false;
    }
  }

  async function markVerified() {
    if (!peer) return;
    busy = true;
    try {
      await vault.pin(peer, true);
      peer = { ...peer };
      toast.show(`${peer.email} verified`);
    } catch {
      error = 'Could not save that. Try again.';
    } finally {
      busy = false;
    }
  }
</script>

<Modal bind:open title="Share item" eyebrow={item.data.name}>
  <form id="share-form" class="f" onsubmit={submit}>
    {#if !peer}
      <label class="label" for="share-email">Email</label>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="share-email" class="input" type="email" bind:value={email} autofocus required />
      <p class="muted small">The item key is encrypted for their public key on this device. The server only passes it on.</p>
    {:else}
      <div class="who">
        <strong>{peer.email}</strong>
        <button type="button" class="link" onclick={() => ((peer = null), (error = null))}>Change</button>
      </div>
      <SafetyNumber {peer} onverify={markVerified} {busy} />
      {#if peer.status !== 'changed'}
        <span class="label">Permission</span>
        <Segmented label="Permission" full bind:value={permission} options={[{ value: 'read', label: 'Can read' }, { value: 'edit', label: 'Can edit' }]} />
      {/if}
    {/if}
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" type="button" onclick={() => (open = false)}>Cancel</button>
    {#if !peer}
      <button class="btn btn-primary" type="submit" form="share-form" disabled={busy || !email}>{busy ? 'Looking up…' : 'Next'}</button>
    {:else}
      <button class="btn btn-primary" type="submit" form="share-form" disabled={busy || peer.status === 'changed'}>{busy ? 'Sharing…' : peer.status === 'verified' ? 'Share' : 'Share without verifying'}</button>
    {/if}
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
  .who {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 14px;
  }
</style>
