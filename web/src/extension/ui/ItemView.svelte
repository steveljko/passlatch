<script lang="ts">
  import { parseTotp, totp } from '../../lib/crypto/totp';
  import Icon from '../../lib/ui/Icon.svelte';
  import { safeHref, type VaultItem } from '../../lib/vault/types';
  import { ext } from '../lib/browser';
  import { copy } from '../lib/copy';
  import { fillAndClose } from '../lib/fillui';
  import Code from './Code.svelte';
  import Tile from './Tile.svelte';

  let { item, onback, canFill = false }: { item: VaultItem; onback: () => void; canFill?: boolean } = $props();
  const d = $derived(item.data);
  const href = $derived(safeHref(d.url));
  let reveal = $state(false);

  function copyCode() {
    const c = d.totp ? parseTotp(d.totp) : null;
    if (c) void copy(totp(c).code, 'Code');
  }
</script>

<div class="head">
  <button class="icon-btn" aria-label="Back" title="Back" onclick={onback}><Icon name="arrowleft" size={18} /></button>
  <Tile name={d.name} />
  <h1 class="display">{d.name}</h1>
  {#if canFill}<button class="btn btn-primary fill" onclick={() => fillAndClose(item)}>Fill</button>{/if}
</div>

<dl>
  {#if d.username}
    <div class="row">
      <dt>Username</dt>
      <dd>{d.username}</dd>
      <button class="icon-btn" aria-label="Copy username" title="Copy username" onclick={() => copy(d.username!, 'Username', false)}><Icon name="copy" size={16} /></button>
    </div>
  {/if}
  {#if d.password}
    <div class="row">
      <dt>Password</dt>
      <dd class="mono">{reveal ? d.password : '••••••••••••'}</dd>
      <button class="icon-btn" aria-label={reveal ? 'Hide password' : 'Show password'} title={reveal ? 'Hide' : 'Show'} onclick={() => (reveal = !reveal)}><Icon name={reveal ? 'eye-off' : 'eye'} size={16} /></button>
      <button class="icon-btn" aria-label="Copy password" title="Copy password" onclick={() => copy(d.password!, 'Password')}><Icon name="copy" size={16} /></button>
    </div>
  {/if}
  {#if d.totp}
    <div class="row">
      <dt>One-time code</dt>
      <dd><Code secret={d.totp} /></dd>
      <button class="icon-btn" aria-label="Copy one-time code" title="Copy code" onclick={copyCode}><Icon name="copy" size={16} /></button>
    </div>
  {/if}
  {#if d.url}
    <div class="row">
      <dt>Website</dt>
      <dd class="one-line" title={d.url}>{d.url}</dd>
      {#if href}
        <button class="icon-btn" aria-label="Open website" title="Open website" onclick={() => ext.tabs.create({ url: href })}><Icon name="external" size={16} /></button>
      {/if}
    </div>
  {/if}
  {#if d.notes}
    <div class="row notes">
      <dt>Notes</dt>
      <dd>{d.notes}</dd>
    </div>
  {/if}
</dl>

<style>
  .head {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 14px 6px;
  }
  .fill {
    margin-left: auto;
    flex: none;
    padding: 6px 16px;
  }
  h1 {
    margin: 0;
    font-size: 18px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  dl {
    margin: 0;
    padding: 6px 14px 14px;
  }
  .row {
    display: grid;
    grid-template-columns: 1fr auto auto;
    grid-template-areas: 'dt b1 b2' 'dd b1 b2';
    align-items: center;
    column-gap: 4px;
    padding: 8px 10px;
    border-radius: 12px;
    background: var(--surface);
    border: 1px solid var(--hairline);
    margin-bottom: 6px;
  }
  dt {
    grid-area: dt;
    font-size: 11px;
    color: var(--muted);
  }
  dd {
    grid-area: dd;
    margin: 0;
    font-size: 14px;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .one-line {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .notes dd {
    white-space: pre-wrap;
    font-size: 13px;
  }
</style>
