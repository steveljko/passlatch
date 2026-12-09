<script lang="ts">
  // After you sign in on a site: save the login, or update its password.
  // It opens hidden and shows itself only when there is something to ask:
  // nothing when the vault already has this exact login.
  import { onMount } from 'svelte';
  import { vault } from '../lib/vault/store.svelte';
  import { newItemData, type VaultItem } from '../lib/vault/types';
  import type { Capture } from './lib/capture';
  import { message } from './lib/errors';
  import { ask, clickProblem, followSize, toPage, visibility, whoami } from './lib/frame';
  import { itemHost, itemsForPage, sameHost } from './lib/match';
  import { session } from './lib/session.svelte';
  import Unlock from './ui/Unlock.svelte';

  let box: HTMLElement;
  let tabId = 0;
  let cap = $state<Capture | null>(null);
  let name = $state('');
  let username = $state('');
  let reveal = $state(false);
  let note = $state<string | null>(null);
  let busy = $state(false);
  /** What was done, fixed at the click: the vault changes right after. */
  let done = $state<'saved' | 'updated' | null>(null);
  let shown = false;
  let seen = () => true;

  const matches = $derived(cap && vault.ready ? itemsForPage(vault.usableItems(), cap.host) : []);
  /** Items saved for exactly this host. Only these can be updated from
   *  here: a page on a subdomain (user content, a compromised blog) must
   *  not be able to rewrite the password saved for the parent domain. */
  const exact = $derived(cap ? matches.filter((i) => sameHost(itemHost(i.data.url), cap!.host)) : []);
  /** The item this login updates: same host, same username. */
  const existing = $derived<VaultItem | undefined>(exact.find((i) => (i.data.username ?? '') === username.trim()));
  /** A parent domain's item has this username: the login is known, so say
   *  nothing, whatever the password. Deciding without looking at the
   *  password keeps the bar from telling a subdomain page whether a
   *  password it filled in is the one saved. */
  const parentHasUser = $derived(!!cap?.username && !existing && matches.some((i) => (i.data.username ?? '') === cap!.username));
  const unchanged = $derived(
    !!cap &&
      (existing
        ? existing.data.password === cap.password
        : parentHasUser || (!cap.username && exact.some((i) => i.data.password === cap!.password))),
  );
  const ready = $derived(session.status !== 'loading' && (session.status !== 'open' || vault.ready));

  onMount(() => {
    seen = visibility(box);
    void (async () => {
      const me = await whoami();
      cap = await ask<Capture>({ type: 'inline-capture' });
      if (!me || !cap) return void (me && toPage(me.tabId, { type: 'inline-close', which: 'save' }));
      tabId = me.tabId;
      name = cap.host.replace(/^www\./, '');
      username = cap.username;
      followSize(tabId, 'save', box);
      await session.init({ touch: false });
    })();
  });

  // Decide once the vault is open (or will not open): stay quiet if the
  // vault already has this login, else show the bar.
  $effect(() => {
    if (!cap || !ready || shown || !tabId) return;
    if (session.status === 'open' && unchanged) {
      void finish(false);
      return;
    }
    shown = true;
    void toPage(tabId, { type: 'inline-show', which: 'save' });
  });

  async function finish(never: boolean) {
    await ask({ type: 'inline-capture-done', never });
    if (tabId) await toPage(tabId, { type: 'inline-close', which: 'save' });
  }

  async function guarded(f: () => Promise<void>) {
    if (busy) return;
    note = null;
    const problem = await clickProblem(tabId, 'save', seen);
    if (problem === 'wait') return;
    if (problem) {
      note = problem;
      return;
    }
    busy = true;
    try {
      await f();
    } catch (err) {
      note = await message(err);
    } finally {
      busy = false;
    }
  }

  const save = () =>
    guarded(async () => {
      const c = cap!;
      const target = existing;
      if (target) {
        if (target.permission === 'read') throw new Error('This login was shared with you read-only, so it cannot be updated.');
        await vault.update(target.id, target.version, { ...target.data, password: c.password });
      } else {
        await vault.create(newItemData({ name: name.trim() || c.host, username: username.trim() || undefined, password: c.password, url: c.origin }));
      }
      done = target ? 'updated' : 'saved';
      setTimeout(() => void finish(false), 900);
    });

  const later = () => guarded(() => finish(false));
  const never = () => guarded(() => finish(true));
</script>

<div class="bar" bind:this={box}>
  <header>
    <img src="./icons/icon-16.png" alt="" width="16" height="16" />
    <span class="title">passlatch</span>
    <button class="x icon-btn" aria-label="Not now" title="Not now" onclick={later}>×</button>
  </header>
  {#if cap}
    {#if done}
      <p class="pad ok" role="status">{done === 'updated' ? 'Password updated.' : 'Saved to your vault.'}</p>
    {:else if session.status === 'locked'}
      <p class="pad lead">Unlock to save your login for <strong>{cap.host}</strong>.</p>
      <Unlock embedded />
    {:else if session.status === 'open' && vault.ready}
      <div class="pad body">
        {#if existing}
          <p class="lead">Update the password for <strong>{existing.data.name}</strong>?</p>
          <p class="muted small">{existing.data.username || 'No username'} · {cap.host}</p>
        {:else}
          <p class="lead">Save this login for <strong>{cap.host}</strong>?</p>
          <label class="label" for="sv-name">Name</label>
          <input id="sv-name" class="input" bind:value={name} autocomplete="off" />
          <label class="label" for="sv-user">Username</label>
          <input id="sv-user" class="input" bind:value={username} autocomplete="off" spellcheck="false" />
        {/if}
        <div class="pw">
          <span class="muted small">Password</span>
          <code>{reveal ? cap.password : '•'.repeat(Math.min(cap.password.length, 16))}</code>
          <button class="link small" type="button" onclick={() => (reveal = !reveal)}>{reveal ? 'Hide' : 'Show'}</button>
        </div>
        <div class="actions">
          <button class="btn btn-primary" disabled={busy} onclick={save}>{busy ? 'Saving…' : existing ? 'Update' : 'Save'}</button>
          <button class="btn" disabled={busy} onclick={later}>Not now</button>
          <button class="link small never" type="button" disabled={busy} onclick={never}>Never for this site</button>
        </div>
      </div>
    {:else if session.status !== 'open' && session.status !== 'loading'}
      <p class="pad lead">To save logins, sign in with the passlatch button in the browser toolbar.</p>
      <div class="actions pad"><button class="btn" onclick={later}>Not now</button></div>
    {/if}
    {#if note}<p class="error-text pad" role="alert">{note}</p>{/if}
  {/if}
</div>

<style>
  .bar {
    display: flex;
    flex-direction: column;
  }
  header {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px 8px 8px 12px;
    border-bottom: 1px solid var(--divider);
    font-size: 13px;
  }
  .title {
    font-weight: 650;
  }
  .x {
    margin-left: auto;
    font-size: 18px;
    line-height: 1;
  }
  .pad {
    margin: 0;
    padding: 12px;
  }
  .body {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .lead {
    margin: 0 0 4px;
    font-size: 14px;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }
  .small {
    font-size: 12px;
  }
  .pw {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 4px;
  }
  .pw code {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 13px;
  }
  .actions {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 8px;
  }
  .never {
    margin-left: auto;
  }
  .ok {
    color: var(--ok);
    font-size: 14px;
  }
</style>
