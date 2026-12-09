<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { WrongSecretKey } from '../lib/app/account';
  import { app, NeedSecretKey } from '../lib/app/app.svelte';
  import { parseSecretKey } from '../lib/crypto/secretkey';
  import Icon from '../lib/ui/Icon.svelte';
  import SecretKeyField from '../lib/ui/SecretKeyField.svelte';
  import Splash from '../lib/ui/Splash.svelte';

  let password = $state('');
  let secret = $state('');
  let needSecret = $state(false);
  let error = $state<string | null>(null);
  let busy = $state(false);
  let passkey = $state(false);
  let input: HTMLInputElement | undefined = $state();

  const email = $derived(app.user?.email ?? '');
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent;
  const biometric = /Mac OS X|iPhone|iPad/.test(ua) ? 'Touch ID' : /Windows/.test(ua) ? 'Windows Hello' : 'Passkey';

  onMount(async () => {
    input?.focus();
    passkey = await app.canUnlockWithPasskey();
  });

  async function run(fn: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await fn();
    } catch (err) {
      if (err instanceof WrongSecretKey) error = needSecret ? 'The master password or Secret Key is wrong.' : 'That master password is wrong.';
      else if (err instanceof NeedSecretKey) {
        needSecret = true;
        error = 'Enter your Secret Key too.';
      } else if (err instanceof DOMException) error = `${biometric} was cancelled.`;
      else error = err instanceof Error ? err.message : 'Could not unlock.';
      password = '';
      await tick();
      input?.focus();
    } finally {
      busy = false;
    }
  }

  function submit(e: SubmitEvent) {
    e.preventDefault();
    if (!password) return;
    const sk = needSecret ? parseSecretKey(secret) : null;
    if (needSecret && !sk?.ok) return void (error = 'Enter a valid Secret Key.');
    void run(() => app.unlockWithPassword(password, sk?.ok ? sk.key : undefined));
  }
</script>

<Splash wordmark title="Unlock">
  <form class="card" onsubmit={submit} novalidate>
    <div class="who">
      <span class="muted email" title={email}>{email}</span>
      <button type="button" class="link" onclick={() => app.signOut()}>Sign out</button>
    </div>

    {#if needSecret}
      <label class="label" for="unlock-secret">Secret Key</label>
      <SecretKeyField bind:value={secret} id="unlock-secret" />
    {/if}

    <input type="email" class="visually-hidden" autocomplete="username" value={email} tabindex="-1" aria-hidden="true" readonly />
    <label class="label" for="unlock-password">Master password</label>
    <input bind:this={input} id="unlock-password" class="input" type="password" autocomplete="current-password" bind:value={password} />

    {#if error}<p class="error-text" role="alert">{error}</p>{/if}

    <button class="btn btn-primary btn-lg" type="submit" disabled={busy || !password}>{busy ? 'Unlocking…' : 'Unlock'}</button>

    {#if passkey}
      <div class="or" aria-hidden="true"><span>or</span></div>
      <button type="button" class="btn btn-secondary btn-lg" disabled={busy} onclick={() => run(() => app.unlockWithPasskey())}><Icon name="fingerprint" /> Unlock with {biometric}</button>
    {/if}
  </form>
</Splash>

<style>
  .card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 22px 24px 24px;
    border-radius: 24px;
    background: var(--surface);
    border: 1px solid var(--hairline);
  }
  .card .btn-lg {
    margin-top: 6px;
  }
  .who {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    font-size: 13px;
  }
  .email {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .or {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: 6px;
    color: var(--muted);
    font-size: 12px;
  }
  .or::before,
  .or::after {
    content: '';
    flex: 1;
    height: 1px;
    background: var(--hairline);
  }
  .or + .btn-lg {
    margin-top: 0;
  }
</style>
