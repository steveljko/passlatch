<script lang="ts">
  import { ApiError } from '../lib/api/client';
  import { WrongCredentials, WrongSecretKey } from '../lib/app/account';
  import { app, NeedSecretKey, PasskeyCannotUnlock } from '../lib/app/app.svelte';
  import { webauthnAvailable } from '../lib/app/webauthn';
  import { parseSecretKey } from '../lib/crypto/secretkey';
  import Icon from '../lib/ui/Icon.svelte';
  import SecretKeyField from '../lib/ui/SecretKeyField.svelte';
  import Splash from '../lib/ui/Splash.svelte';

  type Step = 'email' | 'secret' | 'password' | 'mfa' | 'forgot';
  // Start on the right step at once (see app.signInStart): no jump.
  const start = app.signInStart;
  let step = $state<Step>(start ? (start.knownDevice ? 'password' : 'secret') : 'email');
  let email = $state(start?.email ?? '');
  let secret = $state('');
  let password = $state('');
  let error = $state<string | null>(null);
  let busy = $state(false);
  let afterMfa = $state(false); // Secret Key asked for after the second factor
  let code = $state('');
  let mfaWith = $state<'totp' | 'passkey'>('passkey');
  const hasPasskey = $derived(app.mfaMethods.includes('passkey'));
  const hasTotp = $derived(app.mfaMethods.includes('totp'));
  let knownDevice = !!start?.knownDevice;

  const canSignUp = $derived(!!app.info?.features?.signup);
  const passkeySignIn = $derived(!!app.info?.features?.webauthn && webauthnAvailable());
  const isMock = import.meta.env.MODE === 'mock';


  async function toNext() {
    error = null;
    knownDevice = !!(await app.secretKeyOnDevice(email));
    step = knownDevice ? 'password' : 'secret';
  }

  function focus(node: HTMLElement) {
    node.focus();
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (step === 'email') {
      if (!/^\S+@\S+\.\S+$/.test(email.trim())) return void (error = 'Enter the email address you signed up with.');
      return toNext();
    }
    if (step === 'secret') {
      const p = parseSecretKey(secret);
      if (!p.ok) return void (error = p.reason === 'checksum' ? 'This Secret Key has a typo. Check each character.' : 'Enter your Secret Key from the Emergency Kit.');
      if (afterMfa) return run(() => app.provideSecretKey(p.key));
      step = 'password';
      return;
    }
    if (step === 'mfa') return mfaWith === 'totp' ? totp() : undefined;
    if (step === 'password') {
      const p = secret ? parseSecretKey(secret) : null;
      return run(async () => {
        const r = await app.signIn(email, password, p?.ok ? p.key : null);
        if (r === 'mfa') {
          step = 'mfa';
          code = '';
          // An authenticator code is typed here; a passkey prompt opens at once.
          mfaWith = app.mfaMethods.includes('totp') ? 'totp' : 'passkey';
          if (mfaWith === 'passkey') await passkey();
        }
      });
    }
  }

  async function totp() {
    const c = code.replace(/\s/g, '');
    if (!/^\d{6}$/.test(c)) return void (error = 'Enter the six-digit code from your authenticator app.');
    await run(() => app.completeTotp(c));
    if (error) code = '';
  }

  async function passkey() {
    await run(() => app.completeMfa());
  }

  async function withPasskey() {
    error = null;
    await run(() => app.signInWithPasskey());
  }

  async function run(fn: () => Promise<void>) {
    busy = true;
    try {
      await fn();
      password = '';
    } catch (err) {
      if (err instanceof PasskeyCannotUnlock) error = err.message;
      else if (err instanceof ApiError && err.code === 'passkey_not_for_sign_in')
        error = 'This passkey is only a second step. Sign in with your master password, then allow it under Settings → Security.';
      else if (err instanceof ApiError && err.code === 'login_failed' && step !== 'password') error = 'That passkey isn’t registered on this server.';
      else if (err instanceof WrongCredentials) error = 'That email and master password don’t match. Check both and try again.';
      else if (err instanceof NeedSecretKey) {
        afterMfa = true;
        step = 'secret';
        error = err.message;
      } else if (err instanceof WrongSecretKey) {
        afterMfa = step === 'mfa' || afterMfa;
        step = 'secret';
        error = 'That Secret Key doesn’t belong to this account. Check your Emergency Kit.';
      } else if (err instanceof ApiError && err.code === 'mfa_failed' && mfaWith === 'totp') error = 'That code isn’t right or was already used. Wait for the next one and try again.';
      else if (err instanceof ApiError && err.status === 429) error = 'Too many attempts. Wait a moment and try again.';
      else if (err instanceof ApiError && err.isNetwork) error = 'Can’t reach the server. Check your connection.';
      else if (err instanceof DOMException) error = 'The passkey prompt was closed. Try again when you’re ready.';
      else error = err instanceof Error ? err.message : 'Sign-in failed.';
    } finally {
      busy = false;
    }
  }

  function back() {
    error = null;
    if (step === 'mfa' || afterMfa) {
      app.cancelSignIn();
      afterMfa = false;
      step = 'password';
    } else if (step === 'password' && !knownDevice) step = 'secret';
    else step = 'email';
  }
</script>

{#if step === 'forgot'}
  <Splash title="Forgot your master password?" lede="passlatch can’t reset it. Your vault is encrypted with a key made from your master password and Secret Key, and nobody else, not the server and not an admin, ever has them.">
    <div class="card">
      <h3>What you can do</h3>
      <ul>
        <li>Check your <strong>Emergency Kit</strong>: you may have written the master password on it.</li>
        <li>If another device is still unlocked, open it, then change the master password in <em>Settings → Account</em>.</li>
        <li>If neither works, the vault can’t be recovered. You can start over: ask your admin to delete the account (or remove the data on a single-user server) and sign up again.</li>
      </ul>
      <button class="btn btn-secondary" onclick={() => (step = 'email')}><Icon name="arrowleft" size={15} /> Back to sign in</button>
    </div>
  </Splash>
{:else}
  <Splash wordmark title="Sign in" lede={step === 'mfa' ? (mfaWith === 'totp' ? 'Enter the code from your authenticator app.' : 'Confirm it’s you with your passkey or security key.') : 'Your vault is decrypted on this device. The server never sees your master password.'}>
    <form class="card" onsubmit={submit} novalidate>
      {#if step === 'email'}
        <label class="label" for="email">Email</label>
        <input id="email" class="input" type="email" autocomplete="username" bind:value={email} use:focus required />
      {:else}
        <div class="who">
          <span class="muted">{email}</span>
          <button type="button" class="link" onclick={back}>{step === 'mfa' || afterMfa ? 'Cancel' : 'Change'}</button>
        </div>
      {/if}

      {#if step === 'secret'}
        <label class="label" for="secret-key">Secret Key</label>
        <SecretKeyField bind:value={secret} onscan={(k) => k.email && !email && (email = k.email)} />
        <p class="hint muted">It’s on your Emergency Kit. You need it once on each new device.</p>
      {/if}

      {#if step === 'password'}
        <input type="email" class="visually-hidden" autocomplete="username" value={email} tabindex="-1" aria-hidden="true" readonly />
        <label class="label" for="password">Master password</label>
        <input id="password" class="input" type="password" autocomplete="current-password" bind:value={password} use:focus required />
      {/if}

      {#if step === 'mfa' && mfaWith === 'totp'}
        <label class="label" for="totp">Authentication code</label>
        <input id="totp" class="input mono code" bind:value={code} inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123 456" use:focus aria-invalid={!!error} />
      {:else if step === 'mfa'}
        <button type="button" class="btn btn-primary btn-lg" disabled={busy} onclick={passkey}><Icon name="fingerprint" /> Use passkey or security key</button>
      {/if}

      {#if error}<p class="error-text" role="alert">{error}</p>{/if}

      {#if step !== 'mfa' || mfaWith === 'totp'}
        <button class="btn btn-primary btn-lg" type="submit" disabled={busy}>
          {busy ? 'Unlocking…' : step === 'password' ? 'Sign in' : step === 'mfa' ? 'Verify' : 'Continue'}
        </button>
      {/if}

      <div class="links">
        {#if step === 'mfa' && hasPasskey && hasTotp}
          <button type="button" class="link" onclick={() => ((error = null), mfaWith === 'totp' ? ((mfaWith = 'passkey'), passkey()) : (mfaWith = 'totp'))}>
            {mfaWith === 'totp' ? 'Use a passkey instead' : 'Use an authenticator code instead'}
          </button>
        {/if}
        {#if step === 'password'}<button type="button" class="link" onclick={() => (step = 'forgot')}>Forgot master password?</button>{/if}
      </div>
      {#if passkeySignIn && (step === 'email' || step === 'password')}
        <div class="or" aria-hidden="true"><span>or</span></div>
        <button type="button" class="btn btn-secondary btn-lg" disabled={busy} onclick={withPasskey}><Icon name="fingerprint" /> Sign in with a passkey</button>
      {/if}
      {#if canSignUp && step === 'email'}
        <div class="links"><button type="button" class="link" onclick={() => (app.screen = 'signup')}>Create an account</button></div>
      {/if}
      {#if isMock && step === 'password'}
        <p class="mock">Mock backend · password: <span class="mono">correct horse battery staple</span></p>
      {/if}
    </form>
  </Splash>
{/if}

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
    font-size: 13px;
  }
  .code {
    font-size: 20px;
    letter-spacing: 0.2em;
    text-align: center;
  }
  .hint {
    font-size: 12px;
  }
  .or {
    display: flex;
    align-items: center;
    gap: 10px;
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
  .links {
    display: flex;
    justify-content: space-between;
    gap: 12px;
  }
  .mock {
    font-size: 12px;
    color: var(--muted);
    border-top: 1px solid var(--hairline);
    padding-top: 10px;
  }
  h3 {
    font-size: 16px;
  }
  ul {
    margin: 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    color: var(--muted);
  }
  ul strong,
  ul em {
    color: var(--text);
  }
</style>
