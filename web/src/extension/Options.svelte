<script lang="ts">
  import { onMount } from 'svelte';
  import { ext } from './lib/browser';
  import QuickUnlockSettings from './ui/QuickUnlockSettings.svelte';
  import { AUTO_LOCK_CHOICES, CLIPBOARD_CHOICES, loadSettings, originPattern, saveSettings, serverOrigin, type Settings } from './lib/settings';

  let s = $state<Settings | null>(null);
  let address = $state('');
  let status = $state<{ ok: boolean; text: string } | null>(null);
  let busy = $state(false);

  onMount(async () => {
    s = await loadSettings();
    address = s.server;
  });

  // permissions.request needs the click itself, so it runs before any await.
  function connect(e: SubmitEvent) {
    e.preventDefault();
    status = null;
    const origin = serverOrigin(address);
    if (!origin) {
      status = { ok: false, text: 'Enter an http:// or https:// address, for example http://192.168.1.20:8080.' };
      return;
    }
    busy = true;
    void ext.permissions
      .request({ origins: [originPattern(origin)] })
      .then(async (granted) => {
        if (granted) await check(origin);
        else status = { ok: false, text: 'The extension needs permission to talk to that address.' };
      })
      .finally(() => (busy = false));
  }

  async function check(origin: string) {
    try {
      const r = await fetch(origin + '/api/v1/server-info', { credentials: 'omit', cache: 'no-store' });
      const info = (await r.json()) as { mode?: string; version?: string; opaque?: unknown };
      if (!r.ok || !info.opaque) throw new Error('not passlatch');
      const changed = s!.server !== origin;
      s = await saveSettings({ server: origin });
      address = origin;
      if (changed) await ext.storage.session.clear(); // signed in elsewhere: start over
      status = { ok: true, text: `Connected to passlatch ${info.version ?? ''} (${info.mode === 'multi' ? 'multi-user' : 'single-user'}). Open the extension from the toolbar to sign in.` };
    } catch {
      status = { ok: false, text: 'No passlatch server answered at that address. Check that it is running and that this computer can reach it.' };
    }
  }

  async function set<K extends keyof Settings>(k: K, v: Settings[K]) {
    s = await saveSettings({ [k]: v });
  }

  const lockLabel = (m: number) => (m < 60 ? `${m} minute${m === 1 ? '' : 's'}` : `${m / 60} hour${m === 60 ? '' : 's'}`);
  const clipLabel = (n: number) => (n === 0 ? 'Never' : n < 60 ? `${n} seconds` : `${n / 60} minute${n === 60 ? '' : 's'}`);
</script>

<main>
  <h1 class="display">passlatch extension</h1>
  {#if s}
    <section>
      <h2>Server</h2>
      <form onsubmit={connect}>
        <label class="label" for="server">Address of your passlatch server</label>
        <div class="row">
          <input id="server" class="input" placeholder="http://192.168.1.20:8080" bind:value={address} autocomplete="off" spellcheck="false" />
          <button class="btn btn-primary" disabled={busy || !address}>{busy ? 'Connecting…' : 'Connect'}</button>
        </div>
      </form>
      {#if status}<p class={status.ok ? 'ok' : 'error-text'} role="status">{status.text}</p>{/if}
      <p class="muted">The extension only talks to this address. On a plain http:// address on your home network, anyone on that network who can watch traffic sees encrypted vault data and session tokens, never your password or Secret Key; use https:// if you can.</p>
    </section>
    <section>
      <h2>Security</h2>
      <label class="label" for="lock">Lock after not using the extension for</label>
      <select id="lock" class="input" value={s.autoLockMinutes} onchange={(e) => set('autoLockMinutes', Number(e.currentTarget.value))}>
        {#each AUTO_LOCK_CHOICES as m (m)}<option value={m}>{lockLabel(m)}</option>{/each}
      </select>
      <label class="label" for="clip">Clear a copied password after</label>
      <select id="clip" class="input" value={s.clipboardSeconds} onchange={(e) => set('clipboardSeconds', Number(e.currentTarget.value))}>
        {#each CLIPBOARD_CHOICES as n (n)}<option value={n}>{clipLabel(n)}</option>{/each}
      </select>
      <p class="muted">It also locks when your computer's screen locks. While unlocked, the vault keys are held in the browser's memory for this extension only, never written to disk.</p>
    </section>
    <QuickUnlockSettings />
  {/if}
</main>

<style>
  :global(body) {
    background: var(--bg);
    color: var(--text);
    font-family: var(--font-body);
  }
  main {
    max-width: 560px;
    margin: 0 auto;
    padding: 32px 20px;
  }
  h1 {
    font-size: 26px;
    margin: 0 0 20px;
  }
  h2 {
    font-size: 15px;
    margin: 0 0 10px;
  }
  section {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 18px;
    margin-bottom: 16px;
    border-radius: 16px;
    background: var(--surface);
    border: 1px solid var(--hairline);
  }
  .row {
    display: flex;
    gap: 8px;
  }
  .row .input {
    flex: 1;
  }
  p {
    margin: 4px 0 0;
    font-size: 13px;
    line-height: 1.45;
  }
  .ok {
    color: var(--ok);
  }
</style>
