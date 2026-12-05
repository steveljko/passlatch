<script lang="ts">
  import { onMount } from 'svelte';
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

  onMount(async () => {
    passkey = await app.canUnlockWithPasskey();
    input?.focus();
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
        error = 'Enter your Secret Key too: this device keeps it behind your passkey.';
      } else if (err instanceof DOMException) error = 'The passkey prompt was closed.';
      else error = err instanceof Error ? err.message : 'Could not unlock.';
      password = '';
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

<Splash wordmark title="" lede={`Locked · ${app.user?.email ?? ''}`}>
  <form class="unlock" onsubmit={submit}>
    {#if needSecret}
      <SecretKeyField bind:value={secret} id="unlock-secret" />
    {/if}
    <div class="field">
      <input type="email" class="visually-hidden" autocomplete="username" value={app.user?.email ?? ''} tabindex="-1" aria-hidden="true" readonly />
      <input bind:this={input} type="password" placeholder="Master password" aria-label="Master password" autocomplete="current-password" bind:value={password} />
      <button class="btn btn-primary" type="submit" disabled={busy || !password}>{busy ? 'Unlocking…' : 'Unlock'}</button>
    </div>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <div class="row">
      {#if passkey}
        <button type="button" class="btn btn-secondary" disabled={busy} onclick={() => run(() => app.unlockWithPasskey())}><Icon name="fingerprint" size={16} /> Unlock with passkey</button>
      {/if}
      <button type="button" class="link" onclick={() => app.signOut()}>Sign out</button>
    </div>
  </form>
</Splash>

<style>
  .unlock {
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: stretch;
  }
  .field {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 5px 5px 20px;
    border-radius: 999px;
    background: var(--surface);
    border: 1px solid var(--hairline);
  }
  .field:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }
  .field input[type='password'] {
    flex: 1;
    min-width: 0;
    height: 36px;
    border: 0;
    background: none;
    outline: none;
    font-size: 15px;
  }
  .row {
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 16px;
  }
  .error-text {
    text-align: center;
  }
</style>
