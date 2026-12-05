<script lang="ts" generics="T extends string | number">
  import Icon, { type IconName } from './Icon.svelte';
  let { value = $bindable(), options, label, onchange, full = false }: { value: T; options: { value: T; label: string; icon?: IconName }[]; label: string; onchange?: (v: T) => void; full?: boolean } = $props();

  function pick(v: T) {
    value = v;
    onchange?.(v);
  }
  function key(e: KeyboardEvent) {
    const i = options.findIndex((o) => o.value === value);
    const d = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const next = options[(i + d + options.length) % options.length]!;
    pick(next.value);
    ((e.currentTarget as HTMLElement).querySelector(`[data-v="${next.value}"]`) as HTMLElement | null)?.focus();
  }
</script>

<div class="seg" class:full role="radiogroup" aria-label={label} tabindex="-1" onkeydown={key}>
  {#each options as o (o.value)}
    <button type="button" role="radio" aria-checked={o.value === value} tabindex={o.value === value ? 0 : -1} data-v={o.value} class:on={o.value === value} onclick={() => pick(o.value)}>
      {#if o.icon}<Icon name={o.icon} size={14} />{/if}{o.label}
    </button>
  {/each}
</div>

<style>
  .seg {
    display: inline-flex;
    padding: 3px;
    gap: 2px;
    border-radius: 999px;
    background: var(--surface-2);
  }
  button {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 13px;
    border-radius: 999px;
    font-size: 13px;
    font-weight: 500;
    color: var(--muted);
    white-space: nowrap;
  }
  button:hover {
    color: var(--text);
  }
  .full {
    display: flex;
    width: 100%;
  }
  .full button {
    flex: 1;
    justify-content: center;
    padding: 5px 8px;
  }
  button.on {
    background: var(--seg-on);
    color: var(--text);
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08), 0 0 0 1px var(--hairline);
  }
</style>
