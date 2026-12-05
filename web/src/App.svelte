<script lang="ts">
  import { onMount } from 'svelte';
  import { app } from './lib/app/app.svelte';
  import Toast from './lib/ui/Toast.svelte';
  import Splash from './lib/ui/Splash.svelte';
  import Setup from './pages/Setup.svelte';
  import SignIn from './pages/SignIn.svelte';
  import SignUp from './pages/SignUp.svelte';
  import Unlock from './pages/Unlock.svelte';
  import Vault from './pages/Vault.svelte';

  let { ready }: { ready: Promise<void> } = $props();
  let failed = $state<string | null>(null);

  onMount(() => {
    ready.then(() => app.boot()).catch((e: unknown) => (failed = e instanceof Error ? e.message : 'Something went wrong.'));
  });
</script>

{#if failed}
  <Splash title="Something went wrong" lede={failed}>
    <button class="btn btn-primary btn-lg" onclick={() => location.reload()}>Try again</button>
  </Splash>
{:else if app.screen === 'boot'}
  <Splash title="" pending />
{:else if app.screen === 'setup'}
  <Setup />
{:else if app.screen === 'signin'}
  <SignIn />
{:else if app.screen === 'signup'}
  <SignUp />
{:else if app.screen === 'unlock'}
  <Unlock />
{:else if app.screen === 'vault'}
  <Vault />
{:else if app.screen === 'unreachable'}
  <Splash title="Can't reach the server" lede="Check your connection. This device has no offline copy of a vault to open.">
    <button class="btn btn-primary btn-lg" onclick={() => location.reload()}>Try again</button>
  </Splash>
{/if}
<Toast />
