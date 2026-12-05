<script lang="ts">
  import { ApiError } from '../lib/api/client';
  import { signUp } from '../lib/app/account';
  import { app } from '../lib/app/app.svelte';
  import CreateAccount from '../lib/ui/CreateAccount.svelte';
  import Splash from '../lib/ui/Splash.svelte';

  const q = new URLSearchParams(location.search);
  const invite = q.get('invite') ?? undefined;
  let email = $state(q.get('email') ?? '');
  const policy = app.info?.signupPolicy;

  async function create(e: string, pw: string) {
    try {
      return await signUp(e, pw, invite);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'invite_invalid') throw new Error('This invite is not valid for that email, or it has expired. Ask for a new one.', { cause: err });
      if (err instanceof ApiError && err.code === 'signup_closed') throw new Error('Sign-up is closed on this server.', { cause: err });
      if (err instanceof ApiError && err.status === 409) throw new Error('Could not create an account with that email.', { cause: err });
      throw err;
    }
  }

  function back() {
    history.replaceState(null, '', location.pathname);
    app.screen = 'signin';
  }
</script>

<Splash wordmark title={invite ? 'You’re invited' : 'Create your account'} lede="Your master password never leaves this device. Choose one you’ll remember: it can’t be reset.">
  {#if !invite && policy === 'invite'}
    <p class="muted">This server is invite-only. Open the invite link you were sent.</p>
  {:else}
    <CreateAccount
      bind:email
      emailFixed={!!q.get('email')}
      serverUrl={location.origin}
      {create}
      done={async (e, pw, acct) => {
        history.replaceState(null, '', location.pathname);
        app.welcome = true;
        await app.signIn(e, pw, acct.secretKey);
      }}
    />
  {/if}
  <p class="back"><button class="link" onclick={back}>I already have an account</button></p>
</Splash>

<style>
  .back {
    text-align: center;
    margin-top: 14px;
  }
</style>
