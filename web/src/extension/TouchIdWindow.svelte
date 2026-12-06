<script lang="ts">
  import { onMount } from 'svelte';
  import { ext } from './lib/browser';
  import { message } from './lib/errors';
  import { QuickUnavailable, unlockWithTouchId } from './lib/quick';
  import { session } from './lib/session.svelte';

  let phase = $state<'starting' | 'asking' | 'done' | 'failed'>('starting');
  let error = $state<string | null>(null);

  onMount(async () => {
    await session.init();
    if (session.status === 'open') return finish();
    if (session.status !== 'locked' || !session.quick.touchId || session.quick.due) {
      phase = 'failed';
      error = session.quick.due ? 'Enter your master password in the extension: it is asked every 14 days.' : 'Open the extension and sign in with your master password.';
      return;
    }
    // Test builds wait for the button, so the test can attach a virtual authenticator first.
    if (!__EXT_TEST__) void start();
    else phase = 'failed';
  });

  async function start() {
    phase = 'asking';
    error = null;
    try {
      await session.openWithKeys(await unlockWithTouchId(session.email));
      finish();
    } catch (err) {
      phase = 'failed';
      error = err instanceof QuickUnavailable ? err.message : await message(err);
    }
  }

  function finish() {
    phase = 'done';
    // Reopen the toolbar popup where the browser allows it, then go away.
    const action = ext.action as { openPopup?: () => Promise<void> };
    void Promise.resolve(action.openPopup?.())
      .catch(() => undefined)
      .finally(() => {
        if (!__EXT_TEST__) window.close();
      });
  }
</script>

<main>
  <img src="./icons/icon-48.png" alt="" width="40" height="40" />
  {#if phase === 'done'}
    <h1 class="display">Unlocked</h1>
    <p class="muted">Open passlatch from the toolbar.</p>
  {:else if phase === 'asking' || phase === 'starting'}
    <h1 class="display">Touch ID</h1>
    <p class="muted">Touch the sensor to unlock passlatch{session.email ? ` for ${session.email}` : ''}.</p>
  {:else}
    <h1 class="display">Unlock with Touch ID</h1>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    {#if session.status === 'locked' && session.quick.touchId && !session.quick.due}
      <button class="btn btn-primary" onclick={start}>Use Touch ID</button>
    {/if}
    <button class="link" onclick={() => window.close()}>Close</button>
  {/if}
</main>

<style>
  :global(body) {
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-body);
    margin: 0;
  }
  main {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    padding: 28px 22px;
    text-align: center;
  }
  h1 {
    margin: 0;
    font-size: 20px;
  }
  p {
    margin: 0;
    font-size: 13px;
    line-height: 1.45;
  }
</style>
