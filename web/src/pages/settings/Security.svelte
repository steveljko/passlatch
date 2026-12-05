<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, call, type Schemas } from '../../lib/api/client';
  import { WrongCredentials } from '../../lib/app/account';
  import { app } from '../../lib/app/app.svelte';
  import { webauthnAvailable } from '../../lib/app/webauthn';
  import { emergencyKitPdf } from '../../lib/crypto/kit';
  import type { KdfParams } from '../../lib/crypto/kdf';
  import { download } from '../../lib/import/import';
  import { prefs, savePrefs } from '../../lib/prefs/prefs.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import Switch from '../../lib/ui/Switch.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';

  let creds = $state<Schemas['Passkey'][]>([]);
  let adding = $state(false);
  let name = $state('');
  let removing = $state<Schemas['Passkey'] | null>(null);
  let pw = $state('');
  let error = $state<string | null>(null);
  let busy = $state(false);
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
  const kdf = $derived(app.km?.kdfParams as KdfParams | undefined);

  onMount(load);
  async function load() {
    creds = (await call(api.GET('/webauthn/credentials')).catch(() => ({ credentials: [] }))).credentials ?? [];
  }

  async function add(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      const r = await app.addPasskey(name.trim() || 'Passkey');
      adding = false;
      name = '';
      toast.show(r.prf ? 'Passkey added · it can also unlock this vault' : 'Passkey added');
      await load();
    } catch (err) {
      error = err instanceof ApiError && err.code === 'webauthn_unavailable' ? 'Passkeys need the server’s public URL to be set.' : err instanceof DOMException ? 'The passkey prompt was closed or is not supported here.' : err instanceof Error ? err.message : 'Could not add the passkey.';
    } finally {
      busy = false;
    }
  }

  async function remove(e: SubmitEvent) {
    e.preventDefault();
    if (!removing) return;
    busy = true;
    error = null;
    try {
      await app.removePasskey(removing.id!, pw);
      removing = null;
      pw = '';
      toast.show('Passkey removed');
      await load();
    } catch (err) {
      error = err instanceof WrongCredentials ? 'That master password is wrong.' : err instanceof Error ? err.message : 'Could not remove it.';
    } finally {
      busy = false;
    }
  }

  function kit() {
    download('passlatch-emergency-kit.pdf', emergencyKitPdf({ email: app.user!.email!, serverUrl: app.info?.publicUrl || location.origin, secretKey: app.formattedSecretKey() }), 'application/pdf');
  }
</script>

<Card title="Passkeys and security keys">
  {#each creds as c (c.id)}
    <Row title={c.name || 'Passkey'} description={`Added ${c.createdAt ? fmt.format(new Date(c.createdAt)) : ''}${c.lastUsedAt ? ` · last used ${fmt.format(new Date(c.lastUsedAt))}` : ''}${c.prfUnlock ? ' · can unlock the vault' : ''}`}>
      <button class="icon-btn" aria-label={`Remove ${c.name}`} onclick={() => ((removing = c), (pw = ''), (error = null))}><Icon name="trash" size={16} /></button>
    </Row>
  {:else}
    <Row title="No passkeys yet" description="A passkey or security key becomes a second step at sign-in. With PRF support it can also unlock the vault on this device." />
  {/each}
  <Row title="Add a passkey" description={webauthnAvailable() ? 'Touch ID, Windows Hello, a phone or a security key.' : 'This browser does not support passkeys.'}>
    <button class="btn btn-secondary" disabled={!webauthnAvailable() || !app.info?.features?.webauthn} onclick={() => ((adding = true), (error = null))}><Icon name="fingerprint" size={15} /> Add</button>
  </Row>
  <Row title="Authenticator app" description={app.info?.features?.totp ? 'Time-based codes from an app.' : 'This server does not support authenticator app codes yet. Use a passkey instead.'}>
    <button class="btn btn-secondary" disabled>Set up</button>
  </Row>
</Card>

<Card title="Locking">
  <Row title="Lock after inactivity" description="Wipes keys and decrypted items from memory.">
    <Segmented label="Lock after" bind:value={prefs.lockAfter} onchange={savePrefs} options={[{ value: 60, label: '1 min' }, { value: 300, label: '5 min' }, { value: 900, label: '15 min' }, { value: 3600, label: '1 hour' }]} />
  </Row>
  <Row title="Lock when the device sleeps" description="Also locks when this tab stays hidden for a minute.">
    <Switch label="Lock when the device sleeps" bind:checked={prefs.lockOnSleep} onchange={savePrefs} />
  </Row>
  <Row title="Ask for the master password to reveal or copy" description="Checked on this device; asks again after two minutes.">
    <Switch label="Ask for the master password to reveal or copy" bind:checked={prefs.askToReveal} onchange={savePrefs} />
  </Row>
</Card>

<Card title="Recovery">
  <Row title="Emergency Kit" description="Your email, server address and Secret Key, as a PDF made on this device.">
    <button class="btn btn-secondary" onclick={kit}><Icon name="download" size={15} /> Download</button>
  </Row>
  <Row title="Key derivation" description="Argon2id, then HKDF with your Secret Key.">
    <span class="muted mono kdf">{kdf ? `${Math.round(kdf.memory / 1024)} MiB · ${kdf.iterations} passes · ${kdf.parallelism} lane` : '—'}</span>
  </Row>
</Card>

<Modal bind:open={adding} title="Add a passkey">
  <form id="addpk" class="f" onsubmit={add}>
    <label class="label" for="pkname">Name</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="pkname" class="input" bind:value={name} placeholder="e.g. MacBook Touch ID" maxlength="64" autofocus />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (adding = false)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="addpk" disabled={busy}>{busy ? 'Waiting for passkey…' : 'Continue'}</button>
  {/snippet}
</Modal>

<Modal open={!!removing} title="Remove passkey?" onclose={() => (removing = null)}>
  <form id="rmpk" class="f" onsubmit={remove}>
    <p class="muted">Confirm with your master password to remove “{removing?.name}”.</p>
    <input type="email" class="visually-hidden" autocomplete="username" value={app.user?.email} tabindex="-1" aria-hidden="true" readonly />
    <input class="input" type="password" bind:value={pw} aria-label="Master password" autocomplete="current-password" />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (removing = null)}>Cancel</button>
    <button class="btn btn-danger" type="submit" form="rmpk" disabled={busy || !pw}>Remove</button>
  {/snippet}
</Modal>

<style>
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .kdf {
    font-size: 12px;
  }
</style>
