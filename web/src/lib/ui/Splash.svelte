<script lang="ts">
  import type { Snippet } from 'svelte';
  // pending: only the background, with "Opening…" if it takes a while, so
  // a fast boot goes straight to the next screen without a flash.
  let { title, lede, children, wordmark = false, pending = false }: { title: string; lede?: string; children?: Snippet; wordmark?: boolean; pending?: boolean } = $props();
</script>

<main class="splash">
  <div class="glow" aria-hidden="true"></div>
  <div class="col">
    {#if pending}
      <p class="lede late" role="status">Opening…</p>
    {:else if wordmark}
      <h1 class="wordmark">passlatch</h1>
      {#if title}<h2 class="sub">{title}</h2>{/if}
    {:else}
      <h1 class="title">{title}</h1>
    {/if}
    {#if lede}<p class="lede">{lede}</p>{/if}
    {#if children}<div class="content">{@render children()}</div>{/if}
  </div>
</main>

<style>
  .splash {
    position: relative;
    min-height: 100dvh;
    display: grid;
    place-items: center;
    padding: 48px 20px;
    background: var(--bg);
    overflow: hidden;
  }
  .glow {
    position: absolute;
    inset: -20% -10% auto;
    height: 80%;
    background: radial-gradient(closest-side, color-mix(in srgb, var(--accent) 18%, transparent), transparent);
    pointer-events: none;
  }
  .col {
    position: relative;
    width: min(520px, 100%);
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 12px;
  }
  .wordmark {
    font-size: clamp(64px, 11vw, 112px);
    color: var(--accent);
    line-height: 0.95;
  }
  .title {
    font-size: clamp(36px, 6vw, 56px);
    color: var(--accent);
    line-height: 1.05;
  }
  .sub {
    font-size: 22px;
    font-weight: 600;
  }
  .lede {
    color: var(--muted);
    font-size: 15px;
    max-width: 440px;
  }
  .late {
    opacity: 0;
    animation: appear 0.2s ease-out 0.8s forwards;
  }
  @keyframes appear {
    to {
      opacity: 1;
    }
  }
  .content {
    width: 100%;
    margin-top: 20px;
    text-align: left;
  }
</style>
