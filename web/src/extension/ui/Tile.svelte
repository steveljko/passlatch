<script lang="ts">
  let { name }: { name: string } = $props();
  const letter = $derived((name.trim()[0] ?? '?').toUpperCase());
</script>

<span class="tile" aria-hidden="true">{letter}</span>

<style>
  .tile {
    flex: none;
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border-radius: 9px;
    background: var(--tile);
    font-family: var(--font-display);
    font-weight: 600;
    font-size: 14px;
  }
</style>
