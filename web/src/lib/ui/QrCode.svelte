<script lang="ts">
  import { encode } from 'uqr';

  let { text, size = 176, label }: { text: string; size?: number; label: string } = $props();

  // One path of 1×1 squares; the quiet zone is the padding around it.
  const qr = $derived(encode(text, { ecc: 'M', border: 0 }));
  const d = $derived.by(() => {
    let out = '';
    qr.data.forEach((row, y) => row.forEach((on, x) => on && (out += `M${x} ${y}h1v1h-1z`)));
    return out;
  });
</script>

<svg class="qr" role="img" aria-label={label} width={size} height={size} viewBox={`-3 -3 ${qr.size + 6} ${qr.size + 6}`} shape-rendering="crispEdges">
  <rect x="-3" y="-3" width={qr.size + 6} height={qr.size + 6} fill="#fff" />
  <path {d} fill="#000" />
</svg>

<style>
  .qr {
    display: block;
    border-radius: 12px;
    border: 1px solid var(--hairline);
  }
</style>
