<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError, call } from '../lib/api/client';
  import { createFirstAccount } from '../lib/app/account';
  import { app } from '../lib/app/app.svelte';
  import CreateAccount from '../lib/ui/CreateAccount.svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Splash from '../lib/ui/Splash.svelte';
  import { toast } from '../lib/ui/toasts.svelte';

  let step = $state(1);
  let token = $state('');
  let mode = $state<'single' | 'multi'>('single');
  let modeFixed = $state('');
  let urlFixed = $state(false);
  let publicUrl = $state(location.origin);
  let policy = $state<'invite' | 'open' | 'closed'>('invite');
  let email = $state('');
  let error = $state<string | null>(null);

  onMount(async () => {
    const st = await call(api.GET('/setup/status')).catch(() => null);
    if (st?.modeFixed) {
      modeFixed = st.modeFixed;
      mode = st.modeFixed as 'single' | 'multi';
    }
    urlFixed = !!st?.publicUrlFixed;
  });

  const steps = ['Setup token', 'Who is it for', 'Address', 'Your account'];

  function next(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (step === 1 && token.trim().length < 16) return void (error = 'Paste the whole setup token from the server log.');
    if (step === 3 && !urlFixed && !/^https:\/\/|^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?/.test(publicUrl)) return void (error = 'Use an https:// address (http:// only for localhost).');
    step++;
  }

  async function create(e: string, pw: string) {
    try {
      return await createFirstAccount(e, pw, {
        setupToken: token.trim(),
        ...(modeFixed ? {} : { mode }),
        ...(urlFixed ? {} : { publicUrl: publicUrl.replace(/\/$/, '') }),
        ...(mode === 'multi' ? { signupPolicy: policy } : {}),
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 403) {
        // Back to the token step, with the reason shown there.
        const msg = 'The setup token was not accepted. Check it and try again.';
        step = 1;
        error = msg;
        toast.show(msg, 6000);
        throw new Error(msg, { cause: err });
      }
      if (err instanceof ApiError && err.status === 429) {
        const msg = 'Too many wrong setup tokens. Wait a minute and try again.';
        toast.show(msg, 6000);
        throw new Error(msg, { cause: err });
      }
      throw err;
    }
  }
</script>

<Splash wordmark title="Set up your server" lede={`Step ${step} of 4 · ${steps[step - 1]}`}>
  <ol class="dots" aria-hidden="true">
    {#each steps as s, i (s)}<li class:on={i < step}></li>{/each}
  </ol>
  {#if step < 4}
    <form class="card" onsubmit={next} novalidate>
      {#if step === 1}
        <label class="label" for="token">Setup token</label>
        <input id="token" class="input mono" bind:value={token} autocomplete="off" spellcheck="false" aria-invalid={!!error} aria-describedby={error ? 'setup-error' : undefined} />
        <p class="muted small">
          It was printed in the server log when it first started (look for <span class="mono">setup_token</span>) and saved to
          <span class="mono">/data/setup-token</span>. Only someone with access to the server can claim it.
        </p>
      {:else if step === 2}
        <div class="choices" role="radiogroup" aria-label="Who is this server for">
          {#each [{ v: 'single', t: 'Just me', d: 'One account. No sharing, no admin area, no sign-ups.', i: 'user' }, { v: 'multi', t: 'Family or team', d: 'You become the admin. Invite people, share items, manage accounts.', i: 'users' }] as c (c.v)}
            <button type="button" role="radio" aria-checked={mode === c.v} class="choice" class:on={mode === c.v} disabled={!!modeFixed && modeFixed !== c.v} onclick={() => (mode = c.v as 'single')}>
              <Icon name={c.i as 'user'} size={22} />
              <strong>{c.t}</strong>
              <span class="muted">{c.d}</span>
            </button>
          {/each}
        </div>
        <p class="muted small note"><Icon name="info" size={14} /> This can’t be changed later.{modeFixed ? ' It is set by PASSLATCH_MODE on this server.' : ''}</p>
      {:else if step === 3}
        <label class="label" for="url">Public address</label>
        <input id="url" class="input" bind:value={publicUrl} readonly={urlFixed} />
        <p class="muted small">{urlFixed ? 'Set by PASSLATCH_PUBLIC_URL on the server.' : 'The address people use to reach passlatch. Passkeys are tied to it.'}</p>
        {#if mode === 'multi'}
          <span class="label">Who can sign up</span>
          <div class="policies">
            {#each [['invite', 'Invite only', 'You invite people by email (recommended).'], ['open', 'Anyone', 'Anyone who can reach the server can sign up.'], ['closed', 'Nobody', 'Only you, for now.']] as [v, t, d] (v)}
              <label class="policy">
                <input type="radio" name="policy" value={v} bind:group={policy} />
                <span><strong>{t}</strong> <span class="muted">{d}</span></span>
              </label>
            {/each}
          </div>
        {/if}
      {/if}
      {#if error}<p id="setup-error" class="error-text" role="alert">{error}</p>{/if}
      <div class="nav">
        {#if step > 1}<button type="button" class="btn btn-secondary" onclick={() => step--}>Back</button>{/if}
        <button class="btn btn-primary" type="submit">Continue</button>
      </div>
    </form>
  {:else}
    {#if error}<p class="error-text">{error}</p>{/if}
    <CreateAccount
      bind:email
      serverUrl={urlFixed ? location.origin : publicUrl}
      {create}
      done={async (e, pw, acct) => {
        app.welcome = true;
        await app.boot();
        await app.signIn(e, pw, acct.secretKey);
      }}
    />
  {/if}
</Splash>

<style>
  .dots {
    display: flex;
    gap: 6px;
    justify-content: center;
    list-style: none;
    padding: 0;
    margin: 0 0 14px;
  }
  .dots li {
    width: 28px;
    height: 4px;
    border-radius: 999px;
    background: var(--divider);
  }
  .dots li.on {
    background: var(--accent);
  }
  .card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 22px 24px 24px;
    border-radius: 24px;
    background: var(--surface);
    border: 1px solid var(--hairline);
  }
  .small {
    font-size: 12px;
  }
  .note {
    display: flex;
    gap: 6px;
    align-items: flex-start;
    flex-wrap: wrap;
  }
  .choices {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }
  .choice {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 6px;
    padding: 16px;
    border-radius: 18px;
    border: 1px solid var(--hairline);
    background: var(--surface-2);
    text-align: left;
    font-size: 13px;
  }
  .choice.on {
    border-color: var(--accent);
    background: var(--tint);
  }
  .choice.on :global(svg) {
    color: var(--accent);
  }
  .choice:disabled {
    opacity: 0.4;
  }
  .policies {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .policy {
    display: flex;
    gap: 10px;
    align-items: flex-start;
    font-size: 13px;
  }
  .policy input {
    accent-color: var(--accent);
    margin-top: 3px;
  }
  .nav {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 6px;
  }
  @media (max-width: 520px) {
    .choices {
      grid-template-columns: 1fr;
    }
  }
</style>
