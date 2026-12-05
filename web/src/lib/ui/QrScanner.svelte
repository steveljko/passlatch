<script lang="ts">
  import jsQR from 'jsqr';
  import { onDestroy, onMount } from 'svelte';

  let { ondetect }: { ondetect: (text: string) => void } = $props();
  let video: HTMLVideoElement | undefined = $state();
  let error = $state<string | null>(null);
  let stream: MediaStream | null = null;
  let raf = 0;
  const canvas = document.createElement('canvas');

  onMount(async () => {
    try {
      stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
      video!.srcObject = stream;
      await video!.play();
      raf = requestAnimationFrame(scan);
    } catch {
      error = 'The camera is not available. You can upload a photo of the Emergency Kit instead.';
    }
  });

  onDestroy(() => {
    cancelAnimationFrame(raf);
    stream?.getTracks().forEach((t) => t.stop());
  });

  function decode(source: CanvasImageSource, w: number, h: number): string | null {
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d', { willReadFrequently: true })!;
    ctx.drawImage(source, 0, 0, w, h);
    return jsQR(ctx.getImageData(0, 0, w, h).data, w, h)?.data ?? null;
  }

  function scan() {
    if (video && video.readyState >= 2) {
      const text = decode(video, video.videoWidth, video.videoHeight);
      if (text) return ondetect(text);
    }
    raf = requestAnimationFrame(scan);
  }

  async function file(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (!f) return;
    const bmp = await createImageBitmap(f);
    const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
    const text = decode(bmp, Math.round(bmp.width * scale), Math.round(bmp.height * scale));
    if (text) ondetect(text);
    else error = 'No QR code found in that image.';
  }
</script>

<div class="qr">
  <video bind:this={video} playsinline muted></video>
  {#if error}<p class="muted">{error}</p>{/if}
  <label class="btn btn-secondary">
    Upload a photo
    <input class="visually-hidden" type="file" accept="image/*" onchange={file} />
  </label>
</div>

<style>
  .qr {
    display: flex;
    flex-direction: column;
    gap: 12px;
    align-items: center;
  }
  video {
    width: 100%;
    max-height: 320px;
    border-radius: 18px;
    background: var(--surface-2);
    object-fit: cover;
  }
  p {
    font-size: 13px;
    text-align: center;
  }
</style>
