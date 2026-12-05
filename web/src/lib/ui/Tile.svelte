<script lang="ts">
  let { name, size = 28 }: { name: string; size?: number } = $props();
  const letter = $derived((name.trim()[0] ?? '?').toUpperCase());
</script>

<span class="tile" class:big={size > 32} style:width={`${size}px`} style:height={`${size}px`} aria-hidden="true">{letter}</span>

<style>
  .tile {
    display: grid;
    place-items: center;
    flex: none;
    border-radius: 8px;
    background: var(--tile);
    color: var(--muted);
    font-weight: 600;
    font-size: 12px;
    border: 1px solid var(--hairline);
  }
  .big {
    border-radius: 12px;
    font-size: 18px;
    font-family: var(--font-display);
  }
</style>
