<script lang="ts">
  import type { Snippet } from 'svelte';
  let { title, description, children, below }: { title: string; description?: string; children?: Snippet; below?: Snippet } = $props();
</script>

<div class="row">
  <div class="main">
    <div class="text">
      <div class="t">{title}</div>
      {#if description}<div class="d">{description}</div>{/if}
    </div>
    {#if children}<div class="ctl">{@render children()}</div>{/if}
  </div>
  {#if below}<div class="below">{@render below()}</div>{/if}
</div>

<style>
  .row {
    padding: 14px 0;
    border-top: 1px solid var(--hairline);
  }
  .row:first-of-type {
    border-top: 0;
  }
  .main {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }
  .text {
    min-width: 0;
  }
  .t {
    font-size: 13px;
    font-weight: 600;
  }
  .d {
    font-size: 12px;
    color: var(--muted);
    margin-top: 2px;
  }
  .ctl {
    flex: none;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .below {
    margin-top: 12px;
  }
  @media (max-width: 600px) {
    .main {
      flex-wrap: wrap;
    }
  }
</style>
