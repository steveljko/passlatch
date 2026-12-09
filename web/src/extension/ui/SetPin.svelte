<script lang="ts">
  // Right after the master password: set a PIN, so the next unlocks need
  // only the PIN until the browser closes.
  import { MIN_PIN_LENGTH, pinProblem } from '../lib/quick';
  import { session } from '../lib/session.svelte';

  let pin = $state('');
  let pin2 = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = pinProblem(pin) ?? (pin !== pin2 ? 'The two PINs do not match.' : null);
    if (error) return;
    busy = true;
    try {
      await session.setPin(pin);
    } catch (err) {
      error = err instanceof Error ? err.message : 'Something went wrong.';
    } finally {
      busy = false;
      pin = pin2 = '';
    }
  }
</script>

<form class="f" onsubmit={submit}>
  <h1 class="display">Set a PIN</h1>
  <p class="muted">Unlock with a PIN from now on. Your master password is needed again only after the browser closes, or after 5 wrong PINs.</p>
  <label class="label" for="npin">PIN</label>
  <!-- svelte-ignore a11y_autofocus -->
  <input id="npin" class="input" type="password" inputmode="numeric" autocomplete="off" bind:value={pin} autofocus required minlength={MIN_PIN_LENGTH} />
  <label class="label" for="npin2">PIN again</label>
  <input id="npin2" class="input" type="password" inputmode="numeric" autocomplete="off" bind:value={pin2} required minlength={MIN_PIN_LENGTH} />
  <p class="muted small">At least {MIN_PIN_LENGTH} characters; not 111111 or 123456.</p>
  {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  <button class="btn btn-primary" disabled={busy || pin.length < MIN_PIN_LENGTH}>{busy ? 'Saving…' : 'Save PIN'}</button>
  <button type="button" class="link" onclick={() => session.skipPin()}>Not now</button>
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
</style>
