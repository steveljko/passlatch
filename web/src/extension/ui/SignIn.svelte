<script lang="ts">
  import { message } from '../lib/errors';
  import { NeedSecretKey, session } from '../lib/session.svelte';

  let email = $state(session.email);
  let password = $state('');
  let secretKey = $state('');
  let code = $state('');
  let needKey = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);

  $effect(() => {
    const e = email.trim();
    if (!e.includes('@')) {
      needKey = false;
      return;
    }
    let live = true;
    void session.hasSecretKey(e).then((has) => live && (needKey = !has));
    return () => (live = false);
  });

  async function run(f: () => Promise<void>) {
    error = null;
    busy = true;
    try {
      await f();
    } catch (err) {
      if (!(err instanceof NeedSecretKey)) error = await message(err);
    } finally {
      busy = false;
    }
  }

  const signIn = (e: SubmitEvent) => {
    e.preventDefault();
    return run(() => session.signIn(email, password, needKey ? secretKey : null));
  };
  const totp = (e: SubmitEvent) => {
    e.preventDefault();
    return run(() => session.completeTotp(code.replace(/\s/g, '')));
  };
  const provide = (e: SubmitEvent) => {
    e.preventDefault();
    return run(() => session.provideSecretKey(secretKey));
  };
  const back = () => {
    error = null;
    code = '';
    session.restart();
  };
</script>

{#if session.status === 'mfa'}
  {#if session.mfaMethods.includes('totp')}
    <form class="f" onsubmit={totp}>
      <h1 class="display">Two-step sign-in</h1>
      <p class="muted">Enter the code from your authenticator app.</p>
      <label class="label" for="code">Code</label>
      <!-- svelte-ignore a11y_autofocus -->
      <input id="code" class="input mono" inputmode="numeric" autocomplete="one-time-code" maxlength="8" bind:value={code} autofocus required />
      {#if error}<p class="error-text" role="alert">{error}</p>{/if}
      <button class="btn btn-primary" disabled={busy || code.replace(/\s/g, '').length < 6}>{busy ? 'Checking…' : 'Continue'}</button>
      <button type="button" class="link" onclick={back}>Start again</button>
    </form>
  {:else}
    <div class="f">
      <h1 class="display">Passkey needed</h1>
      <p class="muted">This account signs in with a passkey, which the extension cannot use: passkeys belong to your server's own page. Add an authenticator app in passlatch under Settings, Security, then sign in here with its code.</p>
      <button type="button" class="btn btn-secondary" onclick={back}>Back</button>
    </div>
  {/if}
{:else if session.status === 'secret'}
  <form class="f" onsubmit={provide}>
    <h1 class="display">Secret Key</h1>
    <p class="muted">This browser has not been used with {session.email} before. Enter the Secret Key from your Emergency Kit. It is kept on this browser, encrypted.</p>
    <label class="label" for="sk">Secret Key</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="sk" class="input mono" autocomplete="off" spellcheck="false" placeholder="A3-XXXXXX-…" bind:value={secretKey} autofocus required />
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn btn-primary" disabled={busy || !secretKey}>{busy ? 'Unlocking…' : 'Unlock'}</button>
    <button type="button" class="link" onclick={back}>Start again</button>
  </form>
{:else}
  <form class="f" onsubmit={signIn}>
    <h1 class="display">Sign in</h1>
    {#if session.notice}<p class="notice" role="status">{session.notice}</p>{/if}
    <label class="label" for="email">Email</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="email" class="input" type="email" autocomplete="username" bind:value={email} autofocus={!email} required />
    <label class="label" for="pw">Master password</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="pw" class="input" type="password" autocomplete="current-password" bind:value={password} autofocus={!!email} required />
    {#if needKey}
      <label class="label" for="sk">Secret Key</label>
      <input id="sk" class="input mono" autocomplete="off" spellcheck="false" placeholder="A3-XXXXXX-…" bind:value={secretKey} required />
      <p class="muted small">First time on this browser: it is in your Emergency Kit.</p>
    {/if}
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    <button class="btn btn-primary" disabled={busy || !email || !password}>{busy ? 'Signing in…' : 'Sign in'}</button>
  </form>
{/if}

<style>
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 18px;
  }
  h1 {
    margin: 0 0 4px;
    font-size: 22px;
  }
  p {
    margin: 0;
    font-size: 13px;
    line-height: 1.45;
  }
  .small {
    font-size: 12px;
  }
  .btn {
    margin-top: 8px;
  }
  .link {
    align-self: center;
  }
  .notice {
    padding: 8px 10px;
    border-radius: 10px;
    background: var(--tint);
  }
</style>
