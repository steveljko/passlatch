<script lang="ts">
  import type { Snippet } from 'svelte';
  let { title, children, danger = false }: { title?: string; children: Snippet; danger?: boolean } = $props();
</script>

<section class="card s-card" class:danger>
  {#if title}<h3>{title}</h3>{/if}
  {@render children()}
</section>

<style>
  .s-card {
    padding: 22px 24px 12px;
  }
  .s-card.danger {
    border-color: color-mix(in srgb, var(--danger) 30%, transparent);
  }
  h3 {
    font: 500 13px var(--font-body);
    color: var(--muted);
    letter-spacing: 0;
    margin-bottom: 4px;
  }
  @media (max-width: 600px) {
    .s-card {
      padding: 16px 16px 8px;
      border-radius: 20px;
    }
  }
</style>
