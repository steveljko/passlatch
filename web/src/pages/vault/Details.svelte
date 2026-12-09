<script lang="ts">
  import { onDestroy } from 'svelte';
  import { api, call } from '../../lib/api/client';
  import { app } from '../../lib/app/app.svelte';
  import { copyText } from '../../lib/app/clipboard';
  import { view } from '../../lib/app/view.svelte';
  import { parseTotp, totp } from '../../lib/crypto/totp';
  import Icon from '../../lib/ui/Icon.svelte';
  import StrengthBar from '../../lib/ui/StrengthBar.svelte';
  import Tile from '../../lib/ui/Tile.svelte';
  import { toast } from '../../lib/ui/toasts.svelte';
  import { isExpired } from '../../lib/vault/filter';
  import { KeyChanged, vault, type AccessEntry } from '../../lib/vault/store.svelte';
  import { folderPath, hostOf, safeHref, type VaultItem } from '../../lib/vault/types';
  import ShareDialog from './ShareDialog.svelte';
  import Modal from '../../lib/ui/Modal.svelte';

  let { item, guard }: { item: VaultItem; guard: (fn: () => void) => void } = $props();

  let reveal = $state(false);
  let now = $state(Date.now());
  let access = $state<AccessEntry[] | null>(null);
  let events = $state<{ action: string; at: string }[]>([]);
  let sharing = $state(false);
  let confirmDelete = $state(false);
  const timer = setInterval(() => (now = Date.now()), 1000);
  onDestroy(() => clearInterval(timer));

  const d = $derived(item.data);
  const href = $derived(safeHref(d.url));
  const totpCfg = $derived(d.totp ? parseTotp(d.totp) : null);
  const code = $derived(totpCfg ? totp(totpCfg, now) : null);
  const fav = $derived(vault.isFavorite(item.id));
  const folder = $derived(folderPath(vault.meta.folders, d.folderId).join(' / '));
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  const dateOnly = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
  /** Who shared it, as its signature confirms: never the email written
   *  inside the item, which whoever made it could set to anything. */
  const share = $derived(vault.shareInfo(item));
  const owner = $derived(item.permission === 'owner' ? 'You' : (share?.sender ?? 'Unknown sender'));
  const canEdit = $derived(item.permission !== 'read');

  // Reset per item; load the access list and activity.
  $effect(() => {
    const id = item.id;
    reveal = false;
    access = null;
    events = [];
    if (app.multi && item.permission === 'owner') vault.accessList(id).then((a) => (access = a), () => (access = null));
    call(api.GET('/account/audit', { params: { query: { limit: 200 } } }))
      .then((r) => (events = (r.events ?? []).filter((e) => e.itemId === id).map((e) => ({ action: e.action ?? '', at: e.at ?? '' }))))
      .catch(() => undefined);
  });

  const ACTIONS: Record<string, string> = {
    'item.create': 'Created',
    'item.update': 'Edited',
    'item.share': 'Shared',
    'item.unshare': 'Access removed',
    'item.rotate': 'Key rotated',
    'item.delete': 'Deleted',
  };

  function copyAll() {
    const lines = [d.name, d.username && `Username: ${d.username}`, d.password && `Password: ${d.password}`, d.url && `Website: ${d.url}`, d.notes && `Notes: ${d.notes}`].filter(Boolean);
    guard(() => copyText(lines.join('\n'), 'Item copied'));
  }

  async function remove() {
    confirmDelete = false;
    try {
      if (item.permission === 'owner') await vault.remove(item);
      else await vault.leave(item);
      view.close();
      view.selectedId = null;
      toast.show(item.permission === 'owner' ? 'Item deleted' : 'Removed from your vault');
    } catch {
      toast.show('Could not delete the item');
    }
  }

  async function accept() {
    try {
      await vault.accept(item);
      toast.show('Added to your vault');
    } catch (err) {
      toast.show(err instanceof Error ? err.message : 'Could not accept the item');
    }
  }

  async function changePerm(a: AccessEntry, p: 'edit' | 'read') {
    await vault.setPermission(item.id, a.userId, p);
    access = await vault.accessList(item.id);
  }
  async function revoke(a: AccessEntry, rotate: boolean) {
    try {
      await vault.revoke(item, a.userId, rotate);
      access = await vault.accessList(item.id);
      // Rotation keeps them out of future changes; what they already saw
      // they may have kept.
      toast.show(rotate ? `${a.email} removed and key rotated · change the password on the site too` : 'Access removed', 8000);
    } catch (err) {
      toast.show(err instanceof KeyChanged ? `Not removed: ${err.message} (Settings, People)` : 'Could not remove access', 8000);
    }
  }
</script>

<div class="details">
  <header>
    <Tile name={d.name} url={d.url} size={44} />
    <div class="ttl">
      <h2>{d.name || 'Untitled'}</h2>
      {#if d.url}<span class="muted url one-line" title={d.url}>{hostOf(d.url)}</span>{/if}
    </div>
    <button class="icon-btn" aria-label="Close details" onclick={() => view.close()}><Icon name="x" /></button>
  </header>

  <div class="actions">
    {#if href}<a class="btn btn-secondary" href={href} target="_blank" rel="noopener noreferrer"><Icon name="external" size={15} /> Go to site</a>{/if}
    {#if canEdit}<button class="btn btn-secondary" onclick={() => (view.pane = 'edit')}><Icon name="edit" size={15} /> Edit</button>{/if}
    <button class="btn btn-secondary" class:fav aria-pressed={fav} onclick={() => vault.toggleFavorite(item.id).catch(() => toast.show('Could not save'))}>
      <Icon name="star" size={15} filled={fav} />{fav ? 'Favorited' : 'Favorite'}
    </button>
  </div>

  <section>
    <div class="sec-head"><h3>Information</h3><button class="link" onclick={copyAll}>Copy all</button></div>
    <dl>
      {#if d.username}
        <div class="f"><dt>Username</dt><dd>{d.username}</dd><dd class="act"><button class="icon-btn sm" aria-label="Copy username" onclick={() => copyText(d.username!, 'Username copied', false)}><Icon name="copy" size={15} /></button></dd></div>
      {/if}
      {#if d.password}
        <div class="f pw">
          <dt>Password</dt>
          <dd class="mono">{reveal ? d.password : '••••••••••••'}</dd>
          <dd class="act">
            <button class="icon-btn sm" aria-label={reveal ? 'Hide password' : 'Reveal password'} onclick={() => (reveal ? (reveal = false) : guard(() => (reveal = true)))}><Icon name={reveal ? 'eye-off' : 'eye'} size={15} /></button>
            <button class="icon-btn sm" aria-label="Copy password" onclick={() => guard(() => copyText(d.password!, 'Password copied'))}><Icon name="copy" size={15} /></button>
          </dd>
          <dd class="bar"><StrengthBar password={d.password} /></dd>
        </div>
      {/if}
      {#if code}
        <div class="f">
          <dt>One-time code</dt>
          <dd class="mono otp">{code.code.slice(0, Math.ceil(code.code.length / 2))} {code.code.slice(Math.ceil(code.code.length / 2))} <span class="pill countdown">{code.remaining}s</span></dd>
          <dd class="act"><button class="icon-btn sm" aria-label="Copy one-time code" onclick={() => copyText(code.code, 'Code copied')}><Icon name="copy" size={15} /></button></dd>
        </div>
      {/if}
      {#if d.url}
        <div class="f"><dt>Website</dt><dd class="one-line" title={d.url}>{#if href}<a href={href} target="_blank" rel="noopener noreferrer">{d.url}</a>{:else}{d.url}{/if}</dd><dd class="act"><button class="icon-btn sm" aria-label="Copy website" onclick={() => copyText(d.url!, 'Website copied', false)}><Icon name="copy" size={15} /></button></dd></div>
      {/if}
      {#each d.fields ?? [] as fld, i (i)}
        <div class="f"><dt>{fld.label}</dt><dd class:mono={fld.secret}>{fld.secret ? '••••••' : fld.value}</dd><dd class="act"><button class="icon-btn sm" aria-label={`Copy ${fld.label}`} onclick={() => guard(() => copyText(fld.value, `${fld.label} copied`, !!fld.secret))}><Icon name="copy" size={15} /></button></dd></div>
      {/each}
      {#if item.permission === 'owner'}<div class="f"><dt>Folder</dt><dd>{folder || 'No folder'}</dd></div>{/if}
      {#if app.multi}<div class="f"><dt>Owner</dt><dd>{owner}</dd></div>{/if}
      <div class="f"><dt>Created</dt><dd>{fmt.format(new Date(item.createdAt))}</dd></div>
      <div class="f"><dt>Modified</dt><dd>{fmt.format(new Date(item.updatedAt))}</dd></div>
      {#if d.expires}<div class="f"><dt>Expires</dt><dd class:expired={isExpired(item)}>{dateOnly.format(new Date(d.expires + 'T12:00:00'))}{isExpired(item) ? ' · expired' : ''}</dd></div>{/if}
    </dl>
  </section>

  {#if d.notes}
    <section>
      <div class="sec-head"><h3>Description</h3><button class="icon-btn sm" aria-label="Copy description" onclick={() => copyText(d.notes!, 'Description copied', false)}><Icon name="copy" size={15} /></button></div>
      <p class="notes">{d.notes}</p>
    </section>
  {/if}

  {#if d.tags?.length}
    <section>
      <div class="sec-head"><h3>Tags</h3></div>
      <div class="tags">{#each d.tags as t (t)}<button class="pill" onclick={() => view.showTag(t)}>{t}</button>{/each}</div>
    </section>
  {/if}

  {#if app.multi && item.permission === 'owner'}
    <section>
      <div class="sec-head"><h3>Shared with</h3><button class="btn btn-secondary sm" onclick={() => (sharing = true)}><Icon name="share" size={14} /> Share</button></div>
      {#if access && access.length > 1}
        <ul class="people">
          {#each access.filter((a) => a.permission !== 'owner') as a (a.userId)}
            <li>
              <span class="av">{a.email[0]?.toUpperCase()}</span>
              <span class="em">{a.email}</span>
              <select class="perm" value={a.permission} aria-label={`Permission for ${a.email}`} onchange={(e) => changePerm(a, (e.currentTarget as HTMLSelectElement).value as 'edit')}>
                <option value="edit">Can edit</option>
                <option value="read">Can read</option>
              </select>
              <button class="icon-btn sm" aria-label={`Remove ${a.email} and rotate the key`} title="Remove access and rotate the item key" onclick={() => revoke(a, true)}><Icon name="x" size={14} /></button>
            </li>
          {/each}
        </ul>
      {:else}
        <p class="muted small">Only you</p>
      {/if}
    </section>
  {:else if app.multi && item.permission !== 'owner'}
    <section>
      <div class="sec-head"><h3>Shared with you</h3></div>
      <p class="muted small">{owner} shared this with you · <span class="pill">{item.permission === 'edit' ? 'Can edit' : 'Can read'}</span></p>
      {#if share?.status === 'invalid'}
        <p class="error-text" role="alert">
          Who shared this cannot be confirmed: its signature does not match {share.sender ? `${share.sender}’s key` : 'the owner'}. Do not use it, and remove it from your vault.
        </p>
      {:else if share?.status === 'unsigned'}
        <p class="error-text">Shared before passlatch signed shares, so who shared it cannot be confirmed. Ask the owner to share it again.</p>
      {:else if share?.status === 'unverified'}
        <p class="muted small">You have not compared the safety number with {share.sender} yet (Settings → People).</p>
      {:else if share?.status === 'checking'}
        <p class="muted small">Checking who shared this…</p>
      {/if}
      {#if share && !share.accepted && share.status !== 'invalid'}
        <p class="muted small">Until you accept it, the browser extension does not offer it.</p>
        <div class="accept">
          <button class="btn btn-primary sm" disabled={share.status === 'checking'} onclick={accept}>Accept</button>
          <button class="btn btn-secondary sm" onclick={() => (confirmDelete = true)}>Remove</button>
        </div>
      {/if}
    </section>
  {/if}

  {#if events.length}
    <section>
      <div class="sec-head"><h3>Activity</h3></div>
      <ol class="timeline">
        {#each events.slice(0, 8) as e (e.at + e.action)}
          <li><span class="dot"></span><span>{ACTIONS[e.action] ?? e.action}</span><span class="muted">{fmt.format(new Date(e.at))}</span></li>
        {/each}
      </ol>
    </section>
  {/if}

  <div class="danger-zone">
    <button class="btn btn-ghost danger" onclick={() => (confirmDelete = true)}><Icon name="trash" size={15} /> {item.permission === 'owner' ? 'Delete item' : 'Remove from my vault'}</button>
  </div>
</div>

{#if sharing}<ShareDialog bind:open={sharing} {item} onshared={async () => (access = await vault.accessList(item.id))} />{/if}

<Modal bind:open={confirmDelete} title={item.permission === 'owner' ? 'Delete this item?' : 'Remove this item?'}>
  <p class="muted">{item.permission === 'owner' ? `“${d.name}” will be deleted on all your devices and for everyone it is shared with.` : `“${d.name}” will disappear from your vault. The owner keeps it.`}</p>
  {#snippet footer()}
    <button class="btn btn-secondary" onclick={() => (confirmDelete = false)}>Cancel</button>
    <button class="btn btn-danger" onclick={remove}>{item.permission === 'owner' ? 'Delete' : 'Remove'}</button>
  {/snippet}
</Modal>

<style>
  .details {
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  header {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .ttl {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  h2 {
    font-size: 20px;
    overflow-wrap: anywhere;
  }
  .url {
    font-size: 12px;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .actions .btn {
    height: 30px;
    padding: 0 12px;
    font-weight: 500;
    text-decoration: none;
  }
  .fav :global(svg) {
    color: var(--accent);
  }
  .sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 6px;
  }
  h3 {
    font: 500 13px var(--font-body);
    color: var(--muted);
    letter-spacing: 0;
  }
  dl {
    margin: 0;
    display: flex;
    flex-direction: column;
    border: 1px solid var(--hairline);
    border-radius: 16px;
  }
  .f {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 8px;
    min-height: 44px;
    padding: 6px 8px 6px 14px;
    border-top: 1px solid var(--hairline);
  }
  .f:first-child {
    border-top: 0;
  }
  dt {
    width: 96px;
    flex: none;
    font-size: 12px;
    color: var(--muted);
  }
  dd {
    flex: 1;
    min-width: 0;
    margin: 0;
    font-size: 13px;
    overflow-wrap: anywhere;
  }
  /* Long URLs stay on one line and end in "…"; the full one is in the tooltip. */
  .one-line {
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
    overflow-wrap: normal;
  }
  dd a {
    color: var(--text);
  }
  dd.act {
    flex: none;
    display: flex;
  }
  dd.bar {
    flex: none;
    flex-basis: 100%;
    padding: 2px 8px 4px 104px;
  }
  .otp {
    font-size: 15px;
    letter-spacing: 0.04em;
  }
  .countdown {
    font-family: var(--font-body);
    margin-left: 6px;
    color: var(--accent-text);
    background: var(--tint);
    border: 0;
  }
  .expired {
    color: var(--danger);
  }
  .accept {
    display: flex;
    gap: 8px;
    margin-top: 8px;
  }
  .notes {
    white-space: pre-wrap;
    font-size: 13px;
    overflow-wrap: anywhere;
  }
  .tags {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .tags .pill:hover {
    color: var(--text);
  }
  .btn.sm {
    height: 28px;
    padding: 0 12px;
    font-weight: 500;
  }
  .people {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .people li {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
  }
  .av {
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    border-radius: 50%;
    background: var(--chip-on);
    color: var(--chip-on-text);
    font-size: 11px;
    font-weight: 600;
  }
  .em {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .perm {
    height: 26px;
    border-radius: 999px;
    border: 1px solid var(--hairline);
    background: var(--surface);
    padding: 0 8px;
    font-size: 12px;
  }
  .small {
    font-size: 12px;
  }
  .timeline {
    list-style: none;
    margin: 0;
    padding: 0 0 0 4px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    border-left: 1px solid var(--divider);
  }
  .timeline li {
    position: relative;
    display: flex;
    justify-content: space-between;
    gap: 8px;
    padding-left: 14px;
    font-size: 12px;
  }
  .dot {
    position: absolute;
    left: -8.5px;
    top: 4px;
    width: 9px;
    height: 9px;
    border-radius: 50%;
    background: var(--surface);
    border: 2px solid var(--faint);
  }
  .danger-zone {
    border-top: 1px solid var(--hairline);
    padding-top: 12px;
  }
  .danger {
    color: var(--danger);
    padding: 0 10px;
  }
</style>
