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
  // With a passkey: choose it or the master password; without: the password.
  let mode = $state<'choose' | 'password'>('password');
  let input: HTMLInputElement | undefined = $state();

  const email = $derived(app.user?.email ?? '');
  const initials = $derived(
    email
      .split('@')[0]!
      .split(/[\s._-]+/)
      .map((p) => p[0])
      .join('')
      .slice(0, 2)
      .toUpperCase() || '?',
  );
  const ua = typeof navigator === 'undefined' ? '' : navigator.userAgent;
  const biometric = /Mac OS X|iPhone|iPad/.test(ua) ? 'Touch ID' : /Windows/.test(ua) ? 'Windows Hello' : 'Passkey';

  onMount(async () => {
    passkey = await app.canUnlockWithPasskey();
    if (passkey) mode = 'choose';
    else input?.focus();
  });

  async function usePassword() {
    error = null;
    mode = 'password';
    await tick();
    input?.focus();
  }

  async function run(fn: () => Promise<void>) {
    busy = true;
    error = null;
    try {
      await fn();
    } catch (err) {
      if (err instanceof WrongSecretKey) error = needSecret ? 'The master password or Secret Key is wrong.' : 'That master password is wrong.';
      else if (err instanceof NeedSecretKey) {
        needSecret = true;
        mode = 'password';
        error = 'Enter your Secret Key too.';
      } else if (err instanceof DOMException) error = `${biometric} was cancelled.`;
      else error = err instanceof Error ? err.message : 'Could not unlock.';
      password = '';
      if (mode === 'password') {
        await tick();
        input?.focus();
      }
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

<Splash wordmark title="">
  <div class="card">
    <div class="who">
      <span class="avatar" aria-hidden="true">{initials}</span>
      <span class="badge"><Icon name="lock" size={12} /> Locked</span>
      <span class="email" title={email}>{email}</span>
    </div>

    {#if mode === 'choose'}
      <div class="choices">
        <button type="button" class="choice primary" disabled={busy} onclick={() => run(() => app.unlockWithPasskey())}>
          <Icon name="fingerprint" size={26} />
          <span>{busy ? 'Waiting…' : biometric}</span>
        </button>
        <button type="button" class="choice" disabled={busy} onclick={usePassword}>
          <Icon name="key" size={26} />
          <span>Master password</span>
        </button>
      </div>
    {:else}
      <form class="unlock" onsubmit={submit}>
        {#if needSecret}
          <SecretKeyField bind:value={secret} id="unlock-secret" />
        {/if}
        <div class="field">
          <input type="email" class="visually-hidden" autocomplete="username" value={email} tabindex="-1" aria-hidden="true" readonly />
          <input bind:this={input} type="password" placeholder="Master password" aria-label="Master password" autocomplete="current-password" bind:value={password} />
          <button class="btn btn-primary" type="submit" disabled={busy || !password}>{busy ? 'Unlocking…' : 'Unlock'}</button>
        </div>
        {#if passkey}
          <button type="button" class="link back" onclick={() => ((mode = 'choose'), (error = null))}><Icon name="fingerprint" size={14} /> Use {biometric} instead</button>
        {/if}
      </form>
    {/if}

    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  </div>
  <button type="button" class="link out" onclick={() => app.signOut()}>Sign out</button>
</Splash>

<style>
  .card {
    display: flex;
    flex-direction: column;
    gap: 20px;
    width: min(400px, 100%);
    margin: 0 auto;
    padding: 28px 24px 24px;
    border-radius: 28px;
    background: var(--surface);
    border: 1px solid var(--hairline);
    box-shadow: 0 24px 60px -32px color-mix(in srgb, var(--text) 35%, transparent);
    animation: rise 360ms cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  .who {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
  }
  .avatar {
    display: grid;
    place-items: center;
    width: 64px;
    height: 64px;
    border-radius: 50%;
    background: var(--text);
    color: var(--bg);
    font-size: 22px;
    font-weight: 600;
    letter-spacing: 0.02em;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    margin-top: 4px;
    padding: 3px 10px;
    border-radius: 999px;
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    color: var(--text);
    font-size: 12px;
    font-weight: 600;
  }
  .email {
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 15px;
    color: var(--muted);
  }
  .choices {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }
  .choice {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    min-height: 112px;
    padding: 16px 10px;
    border-radius: 20px;
    border: 1px solid var(--hairline);
    background: var(--bg);
    color: var(--text);
    font: inherit;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    transition:
      transform 150ms ease,
      border-color 150ms ease,
      background 150ms ease;
  }
  .choice:hover:not(:disabled) {
    transform: translateY(-2px);
    border-color: color-mix(in srgb, var(--text) 25%, transparent);
  }
  .choice:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .choice:disabled {
    opacity: 0.6;
    cursor: default;
  }
  .choice.primary {
    background: var(--text);
    color: var(--bg);
    border-color: var(--text);
  }
  .unlock {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .field {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 5px 5px 5px 18px;
    border-radius: 999px;
    background: var(--bg);
    border: 1px solid var(--hairline);
  }
  .field:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }
  .field input[type='password'] {
    flex: 1;
    min-width: 0;
    height: 38px;
    border: 0;
    background: none;
    color: var(--text);
    outline: none;
    font-size: 15px;
  }
  .back {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    align-self: center;
  }
  .error-text {
    margin: -6px 0 0;
    text-align: center;
  }
  .out {
    display: block;
    margin: 18px auto 0;
  }
  @keyframes rise {
    from {
      opacity: 0;
      transform: translateY(14px) scale(0.98);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
</style>
