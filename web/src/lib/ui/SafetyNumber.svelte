<script lang="ts">
  import type { Peer } from '../vault/store.svelte';
  import Icon from './Icon.svelte';

  let { peer, onverify, busy = false }: { peer: Peer; onverify: () => void; busy?: boolean } = $props();
</script>

<div class="box" class:changed={peer.status === 'changed'} class:ok={peer.status === 'verified'}>
  {#if peer.status === 'verified'}
    <p class="state"><Icon name="check" size={15} /> Verified. This is the key you compared with them.</p>
  {:else if peer.status === 'changed'}
    <p class="state" role="alert">
      <Icon name="shield" size={15} />
      <span><strong>Their key has changed.</strong> That happens if they deleted and re-created their account, but it can also mean the server is trying to read what you share. Sharing is blocked until you compare the new safety number with them.</span>
    </p>
  {:else}
    <p class="state"><Icon name="shield" size={15} /> Not verified yet. Compare this safety number with {peer.email}, in person or on a call. They see the same number under Settings, People.</p>
  {/if}
  <p class="digits mono" aria-label={`Safety number ${peer.safety.join(' ')}`}>
    {#each peer.safety as g, i (i)}<span>{g}</span>{/each}
  </p>
  {#if peer.status !== 'verified'}
    <button type="button" class="btn btn-secondary" disabled={busy} onclick={onverify}>
      <Icon name="check" size={15} />
      {peer.status === 'changed' ? 'I compared the new number, it matches' : 'The numbers match, mark as verified'}
    </button>
  {/if}
</div>

<style>
  .box {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px;
    border-radius: 14px;
    background: var(--tile);
    border: 1px solid var(--hairline);
  }
  .box.ok {
    border-color: color-mix(in srgb, var(--success, #1f7a3d) 45%, var(--hairline));
  }
  .box.changed {
    background: color-mix(in srgb, var(--danger, #c0392b) 8%, var(--surface));
    border-color: color-mix(in srgb, var(--danger, #c0392b) 50%, var(--hairline));
  }
  .state {
    display: flex;
    gap: 8px;
    align-items: flex-start;
    margin: 0;
    font-size: 13px;
    line-height: 1.45;
  }
  .state :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .digits {
    display: grid;
    grid-template-columns: repeat(4, auto);
    justify-content: center;
    gap: 6px 14px;
    margin: 0;
    font-size: 17px;
    letter-spacing: 0.06em;
  }
  .btn {
    align-self: flex-start;
  }
</style>
