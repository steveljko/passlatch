<script lang="ts">
  import { toast } from './toasts.svelte';
</script>

<div class="wrap" role="status" aria-live="polite">
  {#if toast.message}<div class="toast">{toast.message}</div>{/if}
</div>

<style>
  .wrap {
    position: fixed;
    top: 82px;
    left: 50%;
    transform: translateX(-50%);
    z-index: 100;
    pointer-events: none;
  }
  .toast {
    padding: 8px 16px;
    border-radius: 999px;
    background: var(--chip-on);
    color: var(--chip-on-text);
    font-size: 13px;
    font-weight: 500;
    box-shadow: var(--shadow-menu);
    white-space: nowrap;
  }
</style>
