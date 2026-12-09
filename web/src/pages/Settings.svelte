<script lang="ts">
  import { app } from '../lib/app/app.svelte';
  import { view } from '../lib/app/view.svelte';
  import Account from './settings/Account.svelte';
  import Admin from './settings/Admin.svelte';
  import ImportExport from './settings/ImportExport.svelte';
  import People from './settings/People.svelte';
  import Prefs from './settings/Prefs.svelte';
  import Security from './settings/Security.svelte';

  const TITLES = {
    account: 'Account',
    security: 'Security',
    appearance: 'Appearance',
    clipboard: 'Clipboard and items',
    import: 'Import and export',
    people: 'People',
    admin: 'Admin',
  } as const;
  const s = $derived(view.settings ?? 'account');
</script>

<!-- Keyed by section, so each one animates in. -->
{#key s}
<div class="col">
  <h2>{TITLES[s]}</h2>
  <div class="cards">
    {#if s === 'account'}<Account />
    {:else if s === 'security'}<Security />
    {:else if s === 'appearance' || s === 'clipboard'}<Prefs section={s} />
    {:else if s === 'import'}<ImportExport />
    {:else if s === 'people' && app.multi}<People />
    {:else if s === 'admin' && app.isAdmin}<Admin />
    {/if}
  </div>
</div>
{/key}

<style>
  .col {
    max-width: 760px;
    margin: 0 auto;
    padding: 24px 8px 48px;
  }
  h2 {
    font-size: 26px;
    font-weight: 600;
  }
  h2 {
    margin-bottom: 20px;
  }
  .col {
    animation: rise 320ms cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  .cards {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  /* The cards follow the heading one after another. */
  .cards > :global(.s-card) {
    animation: rise 380ms cubic-bezier(0.22, 1, 0.36, 1) both;
  }
  .cards > :global(.s-card:nth-child(1)) {
    animation-delay: 60ms;
  }
  .cards > :global(.s-card:nth-child(2)) {
    animation-delay: 110ms;
  }
  .cards > :global(.s-card:nth-child(3)) {
    animation-delay: 160ms;
  }
  .cards > :global(.s-card:nth-child(n + 4)) {
    animation-delay: 210ms;
  }
  @keyframes rise {
    from {
      opacity: 0;
      transform: translateY(12px);
    }
    to {
      opacity: 1;
      transform: none;
    }
  }
</style>
