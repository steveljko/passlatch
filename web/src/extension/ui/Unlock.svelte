<script lang="ts">
  import { message } from '../lib/errors';
  import { MIN_PIN_LENGTH, PinErased, QuickUnavailable, WrongPin } from '../lib/quick';
  import { NeedSecretKey, session } from '../lib/session.svelte';
  import { openTouchIdWindow } from '../lib/touchid-window';

  let password = $state('');
  let pin = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);
  /** Chosen "use master password" over the PIN. */
  let usePassword = $state(false);

  const pinMode = $derived(session.quick.pin && !session.quick.due && !usePassword);
  const touchId = $derived(session.quick.touchId && !session.quick.due);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    busy = true;
    try {
      if (pinMode) await session.unlockWithPin(pin);
      else await session.unlock(password);
    } catch (err) {
      if (err instanceof WrongPin || err instanceof PinErased || err instanceof QuickUnavailable) error = err.message;
      else if (!(err instanceof NeedSecretKey)) error = await message(err);
    } finally {
      busy = false;
      password = '';
      pin = '';
    }
  }

  // Straight from the click, and then the popup closes: the system's Touch ID
  // prompt would close it anyway.
  const withTouchId = () => void openTouchIdWindow().then(() => window.close());
</script>

<form class="f" onsubmit={submit}>
  <h1 class="display">Locked</h1>
  <p class="muted">{session.email}</p>
  {#if session.quick.due && (session.quick.pin || session.quick.touchId)}
    <p class="muted note">Enter your master password: passlatch asks for it every 14 days so you keep it in memory. Touch ID and PIN work again after that.</p>
  {/if}
  {#if touchId}
    <button type="button" class="btn btn-primary" onclick={withTouchId}>Unlock with Touch ID</button>
  {/if}
  {#if pinMode}
    <label class="label" for="pin">PIN</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="pin" class="input" type="password" inputmode="numeric" autocomplete="off" bind:value={pin} autofocus={!touchId} required minlength={MIN_PIN_LENGTH} />
  {:else}
    <label class="label" for="pw">Master password</label>
    <!-- svelte-ignore a11y_autofocus -->
    <input id="pw" class="input" type="password" autocomplete="current-password" bind:value={password} autofocus={!touchId} required />
  {/if}
  {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  <button class="btn {touchId ? 'btn-secondary' : 'btn-primary'}" disabled={busy || (pinMode ? pin.length < MIN_PIN_LENGTH : !password)}>
    {busy ? 'Unlocking…' : pinMode ? 'Unlock with PIN' : 'Unlock'}
  </button>
  {#if session.quick.pin && !session.quick.due}
    <button type="button" class="link" onclick={() => ((usePassword = !usePassword), (error = null))}>
      {usePassword ? 'Use PIN instead' : 'Use master password instead'}
    </button>
  {/if}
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
  .note {
    line-height: 1.45;
  }
  .btn {
    margin-top: 8px;
  }
  .link {
    align-self: center;
  }
</style>
