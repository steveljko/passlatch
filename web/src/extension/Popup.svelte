<script lang="ts">
  import { onMount } from 'svelte';
  import Icon from '../lib/ui/Icon.svelte';
  import Toast from '../lib/ui/Toast.svelte';
  import { ext } from './lib/browser';
  import { session } from './lib/session.svelte';
  import SetPin from './ui/SetPin.svelte';
  import SignIn from './ui/SignIn.svelte';
  import Unlock from './ui/Unlock.svelte';
  import VaultView from './ui/VaultView.svelte';

  onMount(() => void session.init({ offerPin: true }));

  const settings = () => void ext.runtime.openOptionsPage().then(() => window.close());
  let denied = $state(false);
  // Straight from the click: browsers only show the prompt for a user action.
  const allow = () => void session.requestPermission().then((ok) => (denied = !ok));
  const openVault = () => void ext.tabs.create({ url: session.server + '/' }).then(() => window.close());
</script>

<div class="popup">
  <header>
    <img src="./icons/icon-32.png" alt="" width="20" height="20" />
    <span class="brand display">passlatch</span>
    <span class="grow"></span>
    {#if session.status !== 'setup' && session.status !== 'loading'}
      <button class="icon-btn" aria-label="Open passlatch in a tab" title="Open passlatch" onclick={openVault}><Icon name="external" size={17} /></button>
    {/if}
    <button class="icon-btn" aria-label="Settings" title="Settings" onclick={settings}><Icon name="settings" size={17} /></button>
    {#if session.status === 'open'}
      <button class="icon-btn" aria-label="Lock" title="Lock" onclick={() => void session.lock()}><Icon name="lock" size={17} /></button>
      <button class="icon-btn" aria-label="Sign out" title="Sign out" onclick={() => void session.signOut()}><Icon name="logout" size={17} /></button>
    {/if}
  </header>
  <main>
    {#if session.status === 'loading'}
      <p class="muted pad">Opening…</p>
    {:else if session.status === 'setup'}
      <div class="pad">
        <h1 class="display">Connect your server</h1>
        <p class="muted">Tell the extension where your passlatch server is, for example http://192.168.1.20:8080.</p>
        <button class="btn btn-primary" onclick={settings}>Set up</button>
      </div>
    {:else if session.status === 'permission'}
      <div class="pad">
        <h1 class="display">Allow access to your server</h1>
        <p class="muted">The browser no longer lets the extension talk to {session.server}. This happens after the extension is reloaded or updated, and in Firefox after a restart.</p>
        <button class="btn btn-primary" onclick={allow}>Allow</button>
        {#if denied}<p class="error-text" role="alert">Without it the extension cannot reach your vault. You can change the address under Settings.</p>{/if}
      </div>
    {:else if session.status === 'locked'}
      <Unlock />
    {:else if session.status === 'pin'}
      <SetPin />
    {:else if session.status === 'open'}
      <VaultView />
    {:else}
      <SignIn />
    {/if}
  </main>
  <Toast />
</div>

<style>
  .popup {
    display: flex;
    flex-direction: column;
    height: 100%;
  }
  header {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 10px 10px 8px 14px;
    border-bottom: 1px solid var(--divider);
  }
  .brand {
    font-weight: 650;
    font-size: 16px;
  }
  .grow {
    flex: 1;
  }
  main {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow-y: auto;
  }
  .pad {
    padding: 18px;
  }
  h1 {
    font-size: 20px;
    margin: 0 0 6px;
  }
  p {
    font-size: 13px;
    line-height: 1.45;
  }
</style>
