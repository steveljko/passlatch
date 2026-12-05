<script lang="ts">
  import { normalizeTag } from '../vault/types';
  import Icon from './Icon.svelte';

  let { tags = $bindable([]), known, id }: { tags: string[]; known: string[]; id?: string } = $props();
  let text = $state('');
  let input: HTMLInputElement | undefined = $state();
  let active = $state(0);

  const q = $derived(normalizeTag(text));
  const matches = $derived(q ? known.filter((t) => t.includes(q) && !tags.includes(t)).slice(0, 6) : []);
  const options = $derived([...matches.map((t) => ({ tag: t, create: false })), ...(q && !known.includes(q) && !tags.includes(q) ? [{ tag: q, create: true }] : [])]);

  function add(t: string) {
    const n = normalizeTag(t);
    if (n && !tags.includes(n)) tags = [...tags, n];
    text = '';
    active = 0;
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Enter' || e.key === ',') {
      if (!q) return;
      e.preventDefault();
      const starts = known.find((t) => t.startsWith(q) && !tags.includes(t));
      add(options[active]?.tag ?? starts ?? q);
    } else if (e.key === 'Backspace' && !text && tags.length) {
      tags = tags.slice(0, -1);
    } else if (e.key === 'ArrowDown' && options.length) {
      e.preventDefault();
      active = (active + 1) % options.length;
    } else if (e.key === 'ArrowUp' && options.length) {
      e.preventDefault();
      active = (active - 1 + options.length) % options.length;
    } else if (e.key === 'Escape' && text) {
      e.stopPropagation();
      text = '';
    }
  }
</script>

<div class="wrap">
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="box" onclick={() => input?.focus()}>
    {#each tags as t (t)}
      <span class="chip">{t}<button type="button" aria-label={`Remove tag ${t}`} onclick={() => (tags = tags.filter((x) => x !== t))}><Icon name="x" size={12} /></button></span>
    {/each}
    <input
      {id}
      bind:this={input}
      bind:value={text}
      onkeydown={key}
      oninput={() => (active = 0)}
      placeholder={tags.length ? '' : 'Add tags'}
      autocomplete="off"
      role="combobox"
      aria-expanded={options.length > 0}
      aria-controls="tag-options"
      aria-autocomplete="list"
    />
  </div>
  {#if options.length}
    <ul class="pop" id="tag-options" role="listbox">
      {#each options as o, i (o.tag + o.create)}
        <li role="option" aria-selected={i === active}>
          <button type="button" class:active={i === active} onmousedown={(e) => e.preventDefault()} onclick={() => add(o.tag)}>
            <Icon name={o.create ? 'plus' : 'tag'} size={14} />
            {o.create ? `Create '${o.tag}'` : o.tag}
          </button>
        </li>
      {/each}
    </ul>
  {/if}
</div>

<style>
  .wrap {
    position: relative;
  }
  .box {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
    min-height: 36px;
    padding: 4px 8px;
    border-radius: 18px;
    background: var(--surface-2);
    border: 1px solid var(--hairline);
    cursor: text;
  }
  .box:focus-within {
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }
  input {
    flex: 1;
    min-width: 80px;
    border: 0;
    background: none;
    outline: none;
    height: 26px;
    font-size: 13px;
    padding: 0 4px;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    height: 24px;
    padding: 0 4px 0 10px;
    border-radius: 999px;
    background: var(--raised);
    box-shadow: var(--shadow-chip);
    border: 1px solid var(--hairline);
    font-size: 12px;
  }
  .chip button {
    display: grid;
    place-items: center;
    width: 18px;
    height: 18px;
    border-radius: 50%;
    color: var(--muted);
  }
  .chip button:hover {
    background: var(--hover);
    color: var(--text);
  }
  .pop {
    position: absolute;
    z-index: 30;
    top: calc(100% + 6px);
    left: 0;
    right: 0;
    margin: 0;
    padding: 6px;
    list-style: none;
    background: var(--raised);
    border: 1px solid var(--hairline);
    border-radius: 14px;
    box-shadow: var(--shadow-menu);
  }
  .pop button {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    height: 30px;
    padding: 0 10px;
    border-radius: 8px;
    font-size: 13px;
    color: var(--text);
  }
  .pop button :global(svg) {
    color: var(--muted);
  }
  .pop button.active,
  .pop button:hover {
    background: var(--surface-2);
  }
</style>
