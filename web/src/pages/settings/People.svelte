<script lang="ts">
  import { ApiError } from '../../lib/api/client';
  import Card from '../../lib/ui/Card.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import SafetyNumber from '../../lib/ui/SafetyNumber.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import { vault, type Peer } from '../../lib/vault/store.svelte';

  let email = $state('');
  let peer = $state<Peer | null>(null);
  let error = $state<string | null>(null);
  let busy = $state(false);
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
  const contacts = $derived(Object.entries(vault.meta.contacts ?? {}).sort((a, b) => a[1].email.localeCompare(b[1].email)));

  async function check(e?: SubmitEvent) {
    e?.preventDefault();
    error = null;
    busy = true;
    try {
      peer = await vault.peer(email.trim().toLowerCase());
    } catch (err) {
      peer = null;
      error = err instanceof ApiError && err.status === 404 ? 'Nobody with that email has an account on this server.' : err instanceof Error ? err.message : 'Could not look them up.';
    } finally {
      busy = false;
    }
  }

  async function verify() {
    if (!peer) return;
    busy = true;
    try {
      await vault.pin(peer, true);
      peer = { ...peer };
      toast.show(`${peer.email} verified`);
    } finally {
      busy = false;
    }
  }

  async function show(addr: string) {
    email = addr;
    await check();
  }

  async function forget(addr: string) {
    await vault.unpin(addr);
    if (peer?.email === addr) peer = null;
    toast.show(`Forgot the key of ${addr}`);
  }
</script>

<Card title="Verify someone">
  <form class="f" onsubmit={check}>
    <p class="muted">
      Before you share, the server gives your browser the other person’s public key. To be sure it is really theirs, compare the safety number with them once, in person or on a call. You both see the same
      number.
    </p>
    <div class="row">
      <input class="input" type="email" bind:value={email} placeholder="their@email" aria-label="Their email" required />
      <button class="btn btn-secondary" type="submit" disabled={busy || !email}>Show number</button>
    </div>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    {#if peer}<SafetyNumber {peer} onverify={verify} {busy} />{/if}
  </form>
</Card>

<Card title="Keys you know">
  {#each contacts as [id, c] (id)}
    <Row title={c.email} description={`${c.verified ? 'Verified' : 'Not verified · remembered when you first shared'} · ${fmt.format(new Date(c.at))}`}>
      <div class="acts">
        <button class="btn btn-ghost" onclick={() => show(c.email)}>{c.verified ? 'Show number' : 'Verify'}</button>
        <button class="icon-btn" aria-label={`Forget the key of ${c.email}`} title="Forget this key" onclick={() => forget(c.email)}><Icon name="trash" size={16} /></button>
      </div>
    </Row>
  {:else}
    <Row title="Nobody yet" description="A person’s key is remembered the first time you share with them, and checked every time after." />
  {/each}
</Card>

<style>
  .f {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 4px 0;
  }
  .f p {
    margin: 0;
    font-size: 13px;
  }
  .row {
    display: flex;
    gap: 8px;
  }
  .row .input {
    flex: 1;
  }
  .acts {
    display: flex;
    gap: 4px;
    align-items: center;
  }
</style>
