<script lang="ts">
  import { parseTotp, totp } from '../../lib/crypto/totp';

  let { secret }: { secret: string } = $props();
  const cfg = $derived(parseTotp(secret));
  let now = $state(Date.now());
  $effect(() => {
    const t = setInterval(() => (now = Date.now()), 1000);
    return () => clearInterval(t);
  });
  const cur = $derived(cfg ? totp(cfg, now) : null);
</script>

{#if cur}
  <span class="code mono" aria-label={`One-time code ${cur.code}, ${cur.remaining} seconds left`}>
    {cur.code.slice(0, 3)}&thinsp;{cur.code.slice(3)}
    <span class="left" class:low={cur.remaining <= 5}>{cur.remaining}</span>
  </span>
{:else}
  <span class="muted">Not a valid code setup</span>
{/if}

<style>
  .code {
    font-size: 15px;
    letter-spacing: 0.04em;
  }
  .left {
    margin-left: 6px;
    font-size: 11px;
    color: var(--muted);
  }
  .low {
    color: var(--danger);
  }
</style>
