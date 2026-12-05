<script lang="ts">
  import { app } from '../app/app.svelte';
  import { prefs } from '../prefs/prefs.svelte';
  import { iconHost, siteIcon, type IconLook } from './siteIcon';

  let { name, url, size = 28 }: { name: string; url?: string; size?: number } = $props();
  const letter = $derived((name.trim()[0] ?? '?').toUpperCase());
  const host = $derived(prefs.websiteIcons && app.info?.features?.icons ? iconHost(url) : null);

  let look = $state<IconLook | null>(null);
  $effect(() => {
    const h = host;
    look = null;
    if (!h) return;
    let live = true;
    siteIcon(h).then((l) => {
      if (live) look = l;
    });
    return () => {
      live = false;
    };
  });
</script>

{#if look}
  <span
    class="tile icon {look.kind}"
    class:big={size > 32}
    style:width={`${size}px`}
    style:height={`${size}px`}
    style:--c={look.kind === 'neutral' ? undefined : look.color}
    aria-hidden="true"
  >
    <img src={look.src} alt="" width={size} height={size} draggable="false" />
  </span>
{:else}
  <span class="tile" class:big={size > 32} style:width={`${size}px`} style:height={`${size}px`} aria-hidden="true">{letter}</span>
{/if}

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
    overflow: hidden;
  }
  .big {
    border-radius: 12px;
    font-size: 18px;
    font-family: var(--font-display);
  }
  .icon img {
    width: 62%;
    height: 62%;
    object-fit: contain;
  }
  /* The icon brings its own background: the tile becomes that colour and
     the icon fills it. */
  .solid {
    background: var(--c);
    border-color: color-mix(in srgb, var(--c) 82%, var(--text));
  }
  .solid img {
    width: 100%;
    height: 100%;
    object-fit: cover;
  }
  /* A shape on transparency: a soft wash of its own colour. */
  .tint {
    background: color-mix(in srgb, var(--c) 16%, var(--surface));
    border-color: color-mix(in srgb, var(--c) 30%, var(--surface));
  }
</style>
