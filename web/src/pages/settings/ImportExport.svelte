<script lang="ts">
  import { download, exportCsv, exportEncrypted } from '../../lib/import/import';
  import { estimateStrength } from '../../lib/crypto/strength';
  import Card from '../../lib/ui/Card.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import StrengthBar from '../../lib/ui/StrengthBar.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import ImportZone from './ImportZone.svelte';

  let encOpen = $state(false);
  let csvOpen = $state(false);
  let pw = $state('');
  let pw2 = $state('');
  let ack = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  const stamp = () => new Date().toISOString().slice(0, 10);

  async function enc(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (estimateStrength(pw).score < 2) return void (error = 'Choose a stronger password for the file.');
    if (pw !== pw2) return void (error = 'The passwords don’t match.');
    busy = true;
    try {
      const f = await exportEncrypted(pw);
      download(`passlatch-export-${stamp()}.json`, JSON.stringify(f, null, 2), 'application/json');
      encOpen = false;
      pw = pw2 = '';
      toast.show('Encrypted export saved');
    } finally {
      busy = false;
    }
  }

  function csv() {
    download(`passlatch-export-${stamp()}.csv`, exportCsv(), 'text/csv');
    csvOpen = false;
    ack = false;
  }
</script>

<Card title="Import">
  <ImportZone />
  <p class="muted note">You can also import a passlatch encrypted export (.json). Items shared with you are not exported.</p>
</Card>

<Card title="Export">
  <Row title="Encrypted export" description="All items you own, as JSON encrypted with a password you choose (Argon2id + XChaCha20-Poly1305).">
    <button class="btn btn-secondary" onclick={() => ((encOpen = true), (error = null))}><Icon name="download" size={15} /> Export</button>
  </Row>
  <Row title="Unencrypted CSV" description="Every password in plain text. Anyone who gets the file can read it.">
    <button class="btn btn-ghost danger" onclick={() => (csvOpen = true)}><Icon name="alert" size={15} /> Export CSV</button>
  </Row>
</Card>

<Modal bind:open={encOpen} title="Encrypted export">
  <form id="encf" class="f" onsubmit={enc}>
    <label class="label" for="ep">Password for the file</label>
    <input id="ep" class="input" type="password" autocomplete="new-password" bind:value={pw} />
    <StrengthBar password={pw} showLabel />
    <label class="label" for="ep2">Confirm</label>
    <input id="ep2" class="input" type="password" autocomplete="new-password" bind:value={pw2} />
    <p class="muted note">This password is separate from your master password. You’ll need it to import the file.</p>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (encOpen = false)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="encf" disabled={busy || !pw}>{busy ? 'Encrypting…' : 'Export'}</button>
  {/snippet}
</Modal>

<Modal bind:open={csvOpen} title="Export unencrypted?" eyebrow="Dangerous">
  <p class="muted">The CSV file contains every password in plain text. Delete it as soon as you’ve used it, and don’t store it in synced folders or email.</p>
  <label class="ack"><input type="checkbox" bind:checked={ack} /> I understand the file is not protected</label>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (csvOpen = false)}>Cancel</button>
    <button class="btn btn-danger" disabled={!ack} onclick={csv}>Export CSV</button>
  {/snippet}
</Modal>

<style>
  .note {
    font-size: 12px;
    margin: 10px 0;
  }
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .danger {
    color: var(--danger);
    padding: 0 12px;
  }
  .ack {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-top: 14px;
    font-size: 13px;
  }
  .ack input {
    accent-color: var(--accent);
  }
</style>
