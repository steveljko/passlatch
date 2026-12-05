<script lang="ts">
  import type { Snippet } from 'svelte';
  let { open = $bindable(false), up = false, align = 'left', children, label }: { open: boolean; up?: boolean; align?: 'left' | 'right'; children: Snippet; label: string } = $props();
  let el: HTMLDivElement | undefined = $state();

  $effect(() => {
    // The first menu item, not a control inside the menu (such as the theme
    // switch), whose arrow keys would then change it.
    if (open) (el?.querySelector('[role=menuitem]') as HTMLElement | null)?.focus();
  });

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.stopPropagation();
      open = false;
      return;
    }
    if (e.defaultPrevented || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return; // handled by a control inside
    e.preventDefault();
    const items = [...(el?.querySelectorAll<HTMLElement>('[role=menuitem]') ?? [])];
    const i = items.indexOf(document.activeElement as HTMLElement);
    items[(i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length]?.focus();
  }
</script>

{#if open}
  <div class="scrim" role="presentation" onclick={() => (open = false)}></div>
  <div class="menu" class:up class:right={align === 'right'} role="menu" aria-label={label} tabindex="-1" bind:this={el} onkeydown={key}>
    {@render children()}
  </div>
{/if}

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 40;
  }
  .menu {
    position: absolute;
    z-index: 41;
    top: calc(100% + 6px);
    left: 0;
    min-width: 220px;
    padding: 6px;
    background: var(--raised);
    border: 1px solid var(--hairline);
    border-radius: 14px;
    box-shadow: var(--shadow-menu);
  }
  .menu.up {
    top: auto;
    bottom: calc(100% + 6px);
  }
  .menu.right {
    left: auto;
    right: 0;
  }
  .menu :global([role='menuitem']) {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 32px;
    padding: 0 10px;
    border-radius: 8px;
    font-size: 13px;
    text-align: left;
  }
  .menu :global([role='menuitem'] svg) {
    color: var(--muted);
  }
  .menu :global([role='menuitem']:hover),
  .menu :global([role='menuitem']:focus-visible) {
    background: var(--surface-2);
    outline: none;
  }
  .menu :global(hr) {
    border: 0;
    border-top: 1px solid var(--hairline);
    margin: 6px 4px;
  }
</style>
