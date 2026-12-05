<script lang="ts">
  import { app } from '../lib/app/app.svelte';
  import { view } from '../lib/app/view.svelte';
  import Account from './settings/Account.svelte';
  import Admin from './settings/Admin.svelte';
  import ImportExport from './settings/ImportExport.svelte';
  import People from './settings/People.svelte';
  import Prefs from './settings/Prefs.svelte';
  import Security from './settings/Security.svelte';

  const META = {
    account: ['Account', 'Your sign-in details and where you are signed in.'],
    security: ['Security', 'Second factors, locking and recovery.'],
    appearance: ['Appearance', 'How passlatch looks on this device.'],
    clipboard: ['Clipboard and items', 'Copying and new items.'],
    import: ['Import and export', 'Bring passwords in, or take them with you.'],
    people: ['People', 'Check that you share with the right person, not with someone the server put in between.'],
    admin: ['Admin', 'Accounts, invites and the audit log for this server.'],
  } as const;
  const s = $derived(view.settings ?? 'account');
</script>

<div class="col">
  <h2>{META[s][0]}</h2>
  <p class="lede">{META[s][1]}</p>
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
  .lede {
    color: var(--muted);
    margin: 4px 0 20px;
  }
  .cards {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
</style>
