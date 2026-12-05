<script lang="ts">
  import { generate, generatedEntropy, type PasswordOptions } from '../crypto/generator';
  import { prefs, savePrefs } from '../prefs/prefs.svelte';
  import { copyText } from '../app/clipboard';
  import Icon from './Icon.svelte';
  import Segmented from './Segmented.svelte';
  import Switch from './Switch.svelte';

  let { onuse }: { onuse?: (pw: string) => void } = $props();
  let o = $state<PasswordOptions>({ ...prefs.generator });
  let pw = $state(generate(prefs.generator));
  const bits = $derived(Math.round(generatedEntropy(o)));
  const tone = $derived(bits < 50 ? 'danger' : bits < 75 ? 'warning' : 'ok');

  function regen() {
    pw = generate(o);
    prefs.generator = { ...o };
    savePrefs();
  }
</script>

<div class="gen">
  <div class="preview">
    <output class="mono" aria-live="polite">{pw}</output>
    <button class="icon-btn" type="button" aria-label="Regenerate" onclick={regen}><Icon name="refresh" /></button>
    <button class="icon-btn" type="button" aria-label="Copy password" onclick={() => copyText(pw, 'Password copied')}><Icon name="copy" /></button>
  </div>
  <div class="entropy">
    <div class="track"><div class="fill {tone}" style:width={`${Math.min(100, (bits / 128) * 100)}%`}></div></div>
    <span class="muted">{bits} bits</span>
  </div>

  <Segmented label="Kind" bind:value={o.kind} options={[{ value: 'password', label: 'Password' }, { value: 'passphrase', label: 'Passphrase' }]} onchange={regen} />

  {#if o.kind === 'password'}
    <label class="row">
      <span>Length <strong>{o.length}</strong></span>
      <input type="range" min="8" max="64" bind:value={o.length} oninput={regen} />
    </label>
    {#each [['upper', 'A–Z'], ['lower', 'a–z'], ['digits', '0–9'], ['symbols', '!#$%']] as [k, l] (k)}
      <div class="row">
        <span>{l}</span>
        <Switch label={l!} bind:checked={o[k as 'upper']} onchange={regen} />
      </div>
    {/each}
  {:else}
    <label class="row">
      <span>Words <strong>{o.words}</strong></span>
      <input type="range" min="3" max="10" bind:value={o.words} oninput={regen} />
    </label>
    <div class="row"><span>Capitalise</span><Switch label="Capitalise" bind:checked={o.capitalize} onchange={regen} /></div>
    <div class="row"><span>Include a number</span><Switch label="Include a number" bind:checked={o.includeNumber} onchange={regen} /></div>
  {/if}
  {#if onuse}
    <button class="btn btn-primary" type="button" onclick={() => onuse(pw)}>Use this password</button>
  {/if}
</div>

<style>
  .gen {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .preview {
    display: flex;
    align-items: center;
    gap: 4px;
    padding: 14px 10px 14px 18px;
    border-radius: 18px;
    background: var(--surface-2);
  }
  output {
    flex: 1;
    font-size: 18px;
    word-break: break-all;
    line-height: 1.35;
  }
  .entropy {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 12px;
  }
  .track {
    flex: 1;
    height: 4px;
    border-radius: 999px;
    background: var(--surface-2);
  }
  .fill {
    height: 100%;
    border-radius: 999px;
  }
  .danger {
    background: var(--danger);
  }
  .warning {
    background: var(--warning);
  }
  .ok {
    background: var(--ok);
  }
  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    font-size: 13px;
  }
  input[type='range'] {
    width: 60%;
    accent-color: var(--accent);
  }
  .btn {
    align-self: flex-end;
  }
</style>
