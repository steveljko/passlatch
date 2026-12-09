<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, call, type Schemas } from '../../lib/api/client';
  import { WrongCredentials } from '../../lib/app/account';
  import { app, PasskeyCannotUnlock } from '../../lib/app/app.svelte';
  import { copyText } from '../../lib/app/clipboard';
  import { webauthnAvailable } from '../../lib/app/webauthn';
  import { emergencyKitPdf } from '../../lib/crypto/kit';
  import type { KdfParams } from '../../lib/crypto/kdf';
  import { download } from '../../lib/import/import';
  import { prefs, savePrefs } from '../../lib/prefs/prefs.svelte';
  import Card from '../../lib/ui/Card.svelte';
  import Icon from '../../lib/ui/Icon.svelte';
  import Modal from '../../lib/ui/Modal.svelte';
  import QrCode from '../../lib/ui/QrCode.svelte';
  import Row from '../../lib/ui/Row.svelte';
  import Segmented from '../../lib/ui/Segmented.svelte';
  import Switch from '../../lib/ui/Switch.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';

  let creds = $state<Schemas['Passkey'][]>([]);
  let adding = $state(false);
  let name = $state('');
  let removing = $state<Schemas['Passkey'] | null>(null);
  let allowing = $state<Schemas['Passkey'] | null>(null);
  let pw = $state('');
  let error = $state<string | null>(null);
  let busy = $state(false);
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
  const kdf = $derived(app.km?.kdfParams as KdfParams | undefined);

  // Authenticator app
  let totpOn = $state(false);
  let totpStep = $state<'closed' | 'password' | 'scan'>('closed');
  let totpSetup = $state<{ setupToken: string; secret: string; uri: string } | null>(null);
  let totpCode = $state('');
  let totpRemoving = $state(false);
  const totpOffered = $derived(!!app.info?.features?.totp);
  const groupedSecret = $derived(totpSetup?.secret.match(/.{1,4}/g)?.join(' ') ?? '');

  onMount(load);
  async function load() {
    const [c, a] = await Promise.all([call(api.GET('/webauthn/credentials')).catch(() => ({ credentials: [] })), call(api.GET('/account')).catch(() => null)]);
    creds = c.credentials ?? [];
    totpOn = !!a?.mfaMethods?.includes('totp');
  }

  function openTotp() {
    totpStep = 'password';
    totpSetup = null;
    totpCode = '';
    pw = '';
    error = null;
  }

  async function totpPassword(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      totpSetup = await app.startTotpSetup(pw);
      pw = '';
      totpStep = 'scan';
    } catch (err) {
      error = err instanceof WrongCredentials ? 'That master password is wrong.' : err instanceof Error ? err.message : 'Could not start the setup.';
    } finally {
      busy = false;
    }
  }

  async function totpConfirm(e: SubmitEvent) {
    e.preventDefault();
    if (!totpSetup) return;
    busy = true;
    error = null;
    try {
      await app.confirmTotp(totpSetup.setupToken, totpCode.replace(/\s/g, ''));
      totpStep = 'closed';
      totpSetup = null;
      toast.show('Authenticator app turned on · you’ll be asked for a code when you sign in');
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.code === 'setup_expired') {
        totpStep = 'password';
        error = 'The setup took too long. Confirm your master password to start again.';
      } else if (err instanceof ApiError && err.code === 'totp_invalid') error = 'That code isn’t right. Check that the time on your phone is set automatically, then try the newest code.';
      else if (err instanceof ApiError && err.status === 429) error = 'Too many attempts. Wait a moment and try again.';
      else error = err instanceof Error ? err.message : 'Could not turn it on.';
    } finally {
      busy = false;
    }
  }

  async function totpRemove(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = null;
    try {
      await app.disableTotp(pw);
      totpRemoving = false;
      pw = '';
      toast.show('Authenticator app removed');
      await load();
    } catch (err) {
      error = err instanceof WrongCredentials ? 'That master password is wrong.' : err instanceof Error ? err.message : 'Could not remove it.';
    } finally {
      busy = false;
    }
  }

  async function copySecret() {
    if (totpSetup) await copyText(totpSetup.secret, 'Setup key copied', true);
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

  async function allow(e: SubmitEvent) {
    e.preventDefault();
    if (!allowing) return;
    busy = true;
    error = null;
    try {
      await app.allowPasskeySignIn(allowing.id!, allowing.credentialId!, pw);
      allowing = null;
      pw = '';
      toast.show('This passkey can now sign you in');
      await load();
    } catch (err) {
      error =
        err instanceof WrongCredentials
          ? 'That master password is wrong.'
          : err instanceof PasskeyCannotUnlock
            ? 'This passkey can’t produce the key that unlocks the vault (it needs PRF support, as in iCloud Keychain, Google Password Manager or a recent security key).'
            : err instanceof DOMException
              ? 'The passkey prompt was closed. Try again, and use this passkey.'
              : err instanceof Error
                ? err.message
                : 'Could not change it.';
    } finally {
      busy = false;
    }
  }

  async function stopSignIn(c: Schemas['Passkey']) {
    try {
      await app.stopPasskeySignIn(c.id!);
      toast.show('Passkey sign-in turned off');
      await load();
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Could not change it.');
    }
  }

  function kit() {
    download('passlatch-emergency-kit.pdf', emergencyKitPdf({ email: app.user!.email!, serverUrl: app.info?.publicUrl || location.origin, secretKey: app.formattedSecretKey() }), 'application/pdf');
  }
</script>

<Card title="Passkeys and security keys">
  {#each creds as c (c.id)}
    <Row title={c.name || 'Passkey'} description={`Added ${c.createdAt ? fmt.format(new Date(c.createdAt)) : ''}${c.lastUsedAt ? ` · last used ${fmt.format(new Date(c.lastUsedAt))}` : ''}${c.signIn ? ' · signs you in without the master password' : c.prfUnlock ? ' · can unlock the vault' : ''}`}>
      {#if c.signIn}
        <button class="btn btn-secondary" onclick={() => stopSignIn(c)}>Stop sign-in</button>
      {:else}
        <button class="btn btn-secondary" onclick={() => ((allowing = c), (pw = ''), (error = null))}>Use to sign in</button>
      {/if}
      <button class="icon-btn" aria-label={`Remove ${c.name}`} onclick={() => ((removing = c), (pw = ''), (error = null))}><Icon name="trash" size={16} /></button>
    </Row>
  {:else}
    <Row title="No passkeys yet" description="A passkey or security key becomes a second step at sign-in. With PRF support it can also unlock the vault, or sign you in instead of the master password." />
  {/each}
  <Row title="Add a passkey" description={webauthnAvailable() ? 'Touch ID, Windows Hello, a phone or a security key.' : 'This browser does not support passkeys.'}>
    <button class="btn btn-secondary" disabled={!webauthnAvailable() || !app.info?.features?.webauthn} onclick={() => ((adding = true), (error = null))}><Icon name="fingerprint" size={15} /> Add</button>
  </Row>
  {#if totpOn}
    <Row title="Authenticator app" description="On · a six-digit code is asked for when you sign in on a new session.">
      <button class="btn btn-secondary" onclick={() => ((totpRemoving = true), (pw = ''), (error = null))}>Remove</button>
    </Row>
  {:else}
    <Row title="Authenticator app" description={totpOffered ? 'Six-digit codes from an app like Aegis, Google Authenticator or 1Password, as a second step at sign-in.' : 'Turned off on this server. Use a passkey instead.'}>
      <button class="btn btn-secondary" disabled={!totpOffered} onclick={openTotp}><Icon name="clock" size={15} /> Set up</button>
    </Row>
  {/if}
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

<Modal open={totpStep !== 'closed'} title="Set up an authenticator app" onclose={() => (totpStep = 'closed')}>
  {#if totpStep === 'password'}
    <form id="totppw" class="f" onsubmit={totpPassword}>
      <p class="muted">Confirm with your master password first.</p>
      <input type="email" class="visually-hidden" autocomplete="username" value={app.user?.email} tabindex="-1" aria-hidden="true" readonly />
      <!-- svelte-ignore a11y_autofocus -->
      <input class="input" type="password" bind:value={pw} aria-label="Master password" autocomplete="current-password" autofocus />
      {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    </form>
  {:else if totpSetup}
    <form id="totpcode" class="f" onsubmit={totpConfirm}>
      <ol class="steps">
        <li>Scan this code with your authenticator app.</li>
      </ol>
      <div class="qrwrap"><QrCode text={totpSetup.uri} label="QR code for your authenticator app" /></div>
      <p class="muted small">Can’t scan it? Enter this setup key instead:</p>
      <div class="secret">
        <span class="mono" aria-label="Setup key">{groupedSecret}</span>
        <button type="button" class="icon-btn sm" aria-label="Copy setup key" onclick={copySecret}><Icon name="copy" size={15} /></button>
      </div>
      <ol class="steps" start="2">
        <li><label for="totp-code">Enter the six-digit code it shows.</label></li>
      </ol>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="totp-code" class="input mono code" bind:value={totpCode} inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123 456" aria-invalid={!!error} aria-describedby={error ? 'totp-error' : undefined} autofocus />
      {#if error}<p id="totp-error" class="error-text" role="alert">{error}</p>{/if}
    </form>
  {/if}
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (totpStep = 'closed')}>Cancel</button>
    {#if totpStep === 'password'}
      <button class="btn btn-primary" type="submit" form="totppw" disabled={busy || !pw}>{busy ? 'Checking…' : 'Continue'}</button>
    {:else}
      <button class="btn btn-primary" type="submit" form="totpcode" disabled={busy || totpCode.replace(/\s/g, '').length !== 6}>Turn on</button>
    {/if}
  {/snippet}
</Modal>

<Modal bind:open={totpRemoving} title="Remove the authenticator app?">
  <form id="rmtotp" class="f" onsubmit={totpRemove}>
    <p class="muted">Sign-ins will no longer ask for a code{creds.some((c) => !c.signIn) ? ', only your passkey' : ''}. Confirm with your master password.</p>
    <input type="email" class="visually-hidden" autocomplete="username" value={app.user?.email} tabindex="-1" aria-hidden="true" readonly />
    <input class="input" type="password" bind:value={pw} aria-label="Master password" autocomplete="current-password" />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (totpRemoving = false)}>Cancel</button>
    <button class="btn btn-danger" type="submit" form="rmtotp" disabled={busy || !pw}>Remove</button>
  {/snippet}
</Modal>

<Modal open={!!allowing} title="Sign in with this passkey?" onclose={() => (allowing = null)}>
  <form id="allowpk" class="f" onsubmit={allow}>
    <p class="muted">
      “{allowing?.name}” will sign you in and unlock the vault on its own, on any device, without your master password, Secret Key or a code. Touch ID or the device PIN is always required. Signing in with the master password will no longer ask for this passkey: either one is enough. Keep your master password and Emergency Kit for when you don’t have the passkey.
    </p>
    <p class="muted">Confirm with your master password, then use the passkey when asked.</p>
    <input type="email" class="visually-hidden" autocomplete="username" value={app.user?.email} tabindex="-1" aria-hidden="true" readonly />
    <input class="input" type="password" bind:value={pw} aria-label="Master password" autocomplete="current-password" />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </form>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (allowing = null)}>Cancel</button>
    <button class="btn btn-primary" type="submit" form="allowpk" disabled={busy || !pw}>{busy ? 'Waiting for passkey…' : 'Allow'}</button>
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
  .steps {
    margin: 0;
    padding-left: 18px;
    font-size: 14px;
  }
  .qrwrap {
    display: grid;
    place-items: center;
    padding: 4px 0;
  }
  .secret {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px 8px 12px;
    border-radius: 10px;
    background: var(--tile);
    border: 1px solid var(--hairline);
    font-size: 13px;
    word-break: break-all;
  }
  .small {
    font-size: 12px;
    margin: 0;
  }
  .code {
    font-size: 18px;
    letter-spacing: 0.15em;
    text-align: center;
  }
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .kdf {
    font-size: 12px;
  }
</style>
