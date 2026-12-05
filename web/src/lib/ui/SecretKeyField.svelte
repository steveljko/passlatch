<script lang="ts">
  import { parseKitQr } from '../crypto/kit';
  import { normalizeSecretKeyInput, parseSecretKey } from '../crypto/secretkey';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  import QrScanner from './QrScanner.svelte';

  let { value = $bindable(''), error = null, id = 'secret-key', onscan }: { value: string; error?: string | null; id?: string; onscan?: (kit: { email: string }) => void } = $props();
  let scanning = $state(false);

  // Show it the way the Emergency Kit does: A3-XXXXXX-…
  function format(raw: string) {
    let s = normalizeSecretKeyInput(raw).slice(0, 30);
    const groups = s.match(/.{1,6}/g) ?? [];
    s = ['A3', ...groups].join('-');
    return raw.trim() ? s : '';
  }
  const parsed = $derived(value ? parseSecretKey(value) : null);
  const hint = $derived(
    error ?? (parsed && !parsed.ok && normalizeSecretKeyInput(value).length >= 30 ? (parsed.reason === 'checksum' ? 'This Secret Key has a typo. Check each character.' : 'That is not a valid Secret Key.') : null),
  );
</script>

<div class="sk">
  <div class="row">
    <input
      {id}
      class="input mono"
      value={value}
      oninput={(e) => (value = format((e.currentTarget as HTMLInputElement).value))}
      placeholder="A3-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX"
      autocomplete="off"
      autocapitalize="characters"
      spellcheck="false"
      aria-invalid={!!hint}
      aria-describedby={hint ? `${id}-err` : undefined}
    />
    <button type="button" class="icon-btn" aria-label="Scan the Emergency Kit QR code" onclick={() => (scanning = true)}><Icon name="qr" /></button>
  </div>
  {#if hint}<p class="error-text" id={`${id}-err`}>{hint}</p>{/if}
</div>

<Modal bind:open={scanning} title="Scan your Emergency Kit">
  {#if scanning}
    <QrScanner
      ondetect={(text) => {
        const kit = parseKitQr(text);
        if (kit) {
          value = format(kit.secretKey);
          onscan?.(kit);
        }
        scanning = false;
      }}
    />
  {/if}
</Modal>

<style>
  .sk {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .row {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .input {
    letter-spacing: 0.02em;
  }
</style>
