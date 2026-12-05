<script lang="ts">
  import { message } from '../lib/errors';
  import { NeedSecretKey, session } from '../lib/session.svelte';

  let password = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    busy = true;
    try {
      await session.unlock(password);
    } catch (err) {
      if (!(err instanceof NeedSecretKey)) error = await message(err);
    } finally {
      busy = false;
      password = '';
    }
  }
</script>

<form class="f" onsubmit={submit}>
  <h1 class="display">Locked</h1>
  <p class="muted">{session.email}</p>
  <label class="label" for="pw">Master password</label>
  <!-- svelte-ignore a11y_autofocus -->
  <input id="pw" class="input" type="password" autocomplete="current-password" bind:value={password} autofocus required />
  {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  <button class="btn btn-primary" disabled={busy || !password}>{busy ? 'Unlocking…' : 'Unlock'}</button>
  <button type="button" class="link" onclick={() => void session.signOut()}>Sign out</button>
</form>

<style>
  .f {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 18px;
  }
  h1 {
    margin: 0;
    font-size: 22px;
  }
  p {
    margin: 0 0 6px;
    font-size: 13px;
  }
  .btn {
    margin-top: 8px;
  }
  .link {
    align-self: center;
  }
</style>
