<script lang="ts">
  import type { Snippet } from 'svelte';
  import Icon from './Icon.svelte';

  let {
    open = $bindable(false),
    title,
    eyebrow,
    onclose,
    children,
    footer,
    wide = false,
  }: { open: boolean; title: string; eyebrow?: string; onclose?: () => void; children: Snippet; footer?: Snippet; wide?: boolean } = $props();

  let dlg: HTMLDialogElement | undefined = $state();

  $effect(() => {
    if (!dlg) return;
    if (open && !dlg.open) dlg.showModal();
    if (!open && dlg.open) dlg.close();
  });

  function close() {
    open = false;
    onclose?.();
  }
</script>

<dialog
  bind:this={dlg}
  class:wide
  aria-labelledby="dlg-title"
  oncancel={(e) => {
    e.preventDefault();
    close();
  }}
  onclick={(e) => {
    if (e.target === dlg) close();
  }}
>
  {#if open}
    <div class="inner">
      <header>
        <div>
          {#if eyebrow}<div class="eyebrow">{eyebrow}</div>{/if}
          <h2 id="dlg-title">{title}</h2>
        </div>
        <button class="close" type="button" aria-label="Close" onclick={close}><Icon name="x" size={18} /></button>
      </header>
      <div class="body scroll">{@render children()}</div>
      {#if footer}<footer>{@render footer()}</footer>{/if}
    </div>
  {/if}
</dialog>

<style>
  dialog {
    width: min(680px, 100vw - 32px);
    max-height: min(86dvh, 900px);
    padding: 0;
    border: 1px solid var(--hairline);
    border-radius: 28px;
    background: var(--surface);
    color: var(--text);
    box-shadow: var(--shadow-dialog);
  }
  dialog:not(.wide) {
    width: min(520px, 100vw - 32px);
  }
  dialog::backdrop {
    background: rgba(0, 0, 0, 0.32);
    backdrop-filter: blur(6px);
  }
  .inner {
    display: flex;
    flex-direction: column;
    max-height: min(86dvh, 900px);
  }
  header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
    padding: 24px 24px 8px 28px;
  }
  h2 {
    font-size: 26px;
    font-weight: 600;
  }
  .close {
    width: 36px;
    height: 36px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    color: var(--muted);
    background: var(--surface-2);
    flex: none;
  }
  .close:hover {
    color: var(--text);
  }
  .body {
    padding: 12px 28px 24px;
    overflow-y: auto;
  }
  footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 14px 24px 22px;
    border-top: 1px solid var(--hairline);
  }
  @media (max-width: 600px) {
    dialog,
    dialog:not(.wide) {
      width: 100vw;
      max-width: 100vw;
      margin: auto 0 0;
      border-radius: 24px 24px 0 0;
    }
  }
</style>
