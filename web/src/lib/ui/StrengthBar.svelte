<script lang="ts">
  import { estimateStrength } from '../crypto/strength';
  let { password, showLabel = false }: { password: string; showLabel?: boolean } = $props();
  const s = $derived(estimateStrength(password));
  const tone = $derived(s.score <= 1 ? 'danger' : s.score === 2 ? 'warning' : 'ok');
</script>

<div class="sb">
  <div class="track" role="meter" aria-label="Password strength" aria-valuemin="0" aria-valuemax="4" aria-valuenow={s.score} aria-valuetext={s.label}>
    <div class="fill {tone}" style:width={password ? `${((s.score + 1) / 5) * 100}%` : '0%'}></div>
  </div>
  {#if showLabel && password}<span class="lbl {tone}">{s.label}</span>{/if}
</div>

<style>
  .sb {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .track {
    flex: 1;
    height: 4px;
    border-radius: 999px;
    background: var(--surface-2);
    overflow: hidden;
  }
  .fill {
    height: 100%;
    border-radius: 999px;
    transition: width 0.2s;
  }
  .danger {
    background: var(--danger);
    color: var(--danger);
  }
  .warning {
    background: var(--warning);
    color: var(--warning);
  }
  .ok {
    background: var(--ok);
    color: var(--ok);
  }
  .lbl {
    background: none;
    font-size: 12px;
    font-weight: 500;
    white-space: nowrap;
  }
</style>
