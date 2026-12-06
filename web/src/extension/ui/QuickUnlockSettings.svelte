<script lang="ts">
  // Settings → Quick unlock: turn Touch ID and PIN unlock on or off. Both
  // need the master password once, which also proves it is the owner.
  import { onMount } from 'svelte';
  import type { KeyMaterial } from '../../lib/api/client';
  import { unlockWithPassword, WrongSecretKey } from '../../lib/app/account';
  import { fromBase64 } from '../../lib/crypto/bytes';
  import { openWithDeviceKey, storedSecretKey } from '../../lib/crypto/device';
  import { keys } from '../../lib/crypto/session';
  import { ext, isFirefox } from '../lib/browser';
  import type { SessionState } from '../lib/messages';
  import { MASTER_PASSWORD_EVERY_DAYS, MAX_PIN_TRIES, MIN_PIN_LENGTH, pinProblem, QuickUnavailable, readRecord, removeMethod, setupPin, setupTouchId, stateOf, type QuickState } from '../lib/quick';

  let auth = $state.raw<SessionState['auth'] | null>(null); // raw: km goes to the crypto worker
  let q = $state<QuickState>({ touchId: false, pin: false, due: false });
  let mode = $state<'touchId' | 'pin' | null>(null);
  let password = $state('');
  let pin = $state('');
  let pin2 = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<string | null>(null);

  async function load() {
    auth = ((await ext.storage.session.get('auth')) as SessionState).auth ?? null;
    q = stateOf(auth ? await readRecord(auth.email) : undefined);
  }
  onMount(() => {
    void load();
    const changed = (_: unknown, area: string) => area === 'session' && void load();
    ext.storage.onChanged.addListener(changed);
    return () => ext.storage.onChanged.removeListener(changed);
  });

  function start(m: 'touchId' | 'pin') {
    mode = m;
    error = done = null;
    password = pin = pin2 = '';
  }

  /** Check the master password and return the keys it opens. */
  async function keysFor(a: NonNullable<typeof auth>) {
    const s = (await ext.storage.session.get('keys')) as SessionState;
    let sk = s.keys ? fromBase64(s.keys.secretKey) : null;
    if (!sk) {
      const rec = await storedSecretKey(a.email).catch(() => undefined);
      if (rec?.kind === 'device') sk = await openWithDeviceKey(rec).catch(() => null);
    }
    if (!sk) throw new Error('This browser does not have your Secret Key. Sign in from the toolbar first.');
    try {
      await unlockWithPassword(a.km as KeyMaterial, password, sk);
    } catch (err) {
      if (err instanceof WrongSecretKey) throw new Error('That master password is not right.', { cause: err });
      throw err;
    }
    return { vaultKey: keys.vaultKey(), secretKey: keys.secretKey() };
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!auth || !mode) return;
    error = null;
    if (mode === 'pin') {
      const p = pinProblem(pin);
      if (p) return void (error = p);
      if (pin !== pin2) return void (error = 'The two PINs do not match.');
    }
    busy = true;
    try {
      const k = await keysFor(auth);
      if (mode === 'pin') await setupPin(auth.email, auth.userId, pin, k);
      else await setupTouchId(auth.email, auth.userId, k);
      done = mode === 'pin' ? 'PIN unlock is on.' : 'Touch ID unlock is on.';
      mode = null;
    } catch (err) {
      error = err instanceof QuickUnavailable || err instanceof Error ? err.message : 'Something went wrong.';
    } finally {
      keys.lock(); // this page does not keep the keys
      busy = false;
      password = pin = pin2 = '';
      await load();
    }
  }

  async function turnOff(m: 'touchId' | 'pin') {
    if (!auth) return;
    await removeMethod(auth.email, m);
    done = m === 'pin' ? 'PIN unlock is off.' : 'Touch ID unlock is off.';
    mode = null;
    await load();
  }
</script>

<section>
  <h2>Quick unlock</h2>
  {#if !auth}
    <p class="muted">Sign in from the toolbar first; then you can unlock with Touch ID or a PIN instead of your master password.</p>
  {:else}
    <p class="muted">
      Unlock the locked extension without typing your master password. It is still needed to sign in after the browser restarts or the server session ends, and every {MASTER_PASSWORD_EVERY_DAYS} days. The keys are wrapped on this browser only and never sent anywhere.
    </p>

    <div class="opt">
      <div>
        <strong>Touch ID</strong>
        <p class="muted">{q.touchId ? 'On.' : 'Uses a passkey this extension makes for itself (not your server passkey). Works in Chrome on a Mac with Touch ID.'}{isFirefox && !q.touchId ? ' Firefox may not offer it to extensions; a PIN works everywhere.' : ''}</p>
      </div>
      {#if q.touchId}
        <button class="btn btn-secondary" onclick={() => turnOff('touchId')}>Turn off</button>
      {:else}
        <button class="btn btn-secondary" onclick={() => start('touchId')} disabled={mode === 'touchId'}>Set up</button>
      {/if}
    </div>

    <div class="opt">
      <div>
        <strong>PIN</strong>
        <p class="muted">{q.pin ? 'On.' : `At least ${MIN_PIN_LENGTH} digits or letters. After ${MAX_PIN_TRIES} wrong tries it is turned off and the master password is needed.`}</p>
      </div>
      {#if q.pin}
        <span class="btns">
          <button class="btn btn-secondary" onclick={() => start('pin')} disabled={mode === 'pin'}>Change</button>
          <button class="btn btn-secondary" onclick={() => turnOff('pin')}>Turn off</button>
        </span>
      {:else}
        <button class="btn btn-secondary" onclick={() => start('pin')} disabled={mode === 'pin'}>Set up</button>
      {/if}
    </div>

    {#if mode}
      <form onsubmit={submit}>
        <label class="label" for="qpw">Master password</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="qpw" class="input" type="password" autocomplete="current-password" bind:value={password} required autofocus />
        {#if mode === 'pin'}
          <label class="label" for="qpin">New PIN</label>
          <input id="qpin" class="input" type="password" inputmode="numeric" autocomplete="off" bind:value={pin} required minlength={MIN_PIN_LENGTH} />
          <label class="label" for="qpin2">New PIN again</label>
          <input id="qpin2" class="input" type="password" inputmode="numeric" autocomplete="off" bind:value={pin2} required minlength={MIN_PIN_LENGTH} />
        {/if}
        <span class="btns">
          <button class="btn btn-primary" disabled={busy || !password}>{busy ? 'Setting up…' : mode === 'pin' ? 'Save PIN' : 'Continue to Touch ID'}</button>
          <button type="button" class="btn btn-ghost" onclick={() => (mode = null)}>Cancel</button>
        </span>
      </form>
    {/if}
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    {#if done}<p class="ok" role="status">{done}</p>{/if}
    <p class="muted">
      While Touch ID or a PIN is on, the extension keeps its server session alive while locked, until the browser closes or the server's maximum session time (12 hours by default). A PIN is weaker than Touch ID against malware that copies the browser's files; it is meant to stop someone at your unlocked computer.
    </p>
  {/if}
</section>

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 18px;
    margin-bottom: 16px;
    border-radius: 16px;
    background: var(--surface);
    border: 1px solid var(--hairline);
  }
  h2 {
    font-size: 15px;
    margin: 0 0 4px;
  }
  .opt {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 0;
    border-top: 1px solid var(--divider);
  }
  .opt strong {
    font-size: 14px;
  }
  form {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 6px;
  }
  .btns {
    display: flex;
    gap: 8px;
    flex-shrink: 0;
  }
  p {
    margin: 2px 0 0;
    font-size: 13px;
    line-height: 1.45;
  }
  .ok {
    color: var(--ok);
  }
</style>
