<script lang="ts">
  // An invisible 8px separator that resizes the element on its left (or
  // right, with invert). Pointer capture for dragging, arrows for keys.
  let {
    value,
    min,
    max,
    label,
    invert = false,
    defaultValue,
    onresize,
    oncollapse,
    ondragging,
  }: {
    value: number;
    min: number;
    max: number;
    label: string;
    invert?: boolean;
    defaultValue: number;
    onresize: (v: number) => void;
    oncollapse?: () => void;
    ondragging?: (d: boolean) => void;
  } = $props();

  let drag: { x: number; start: number } | null = null;
  let active = $state(false);
  const clamp = (v: number) => Math.min(max, Math.max(min, v));

  function down(e: PointerEvent) {
    if (e.button !== 0) return;
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
    drag = { x: e.clientX, start: value };
    active = true;
    ondragging?.(true);
  }
  function move(e: PointerEvent) {
    if (!drag) return;
    const raw = drag.start + (invert ? drag.x - e.clientX : e.clientX - drag.x);
    if (oncollapse && raw < min - 60) {
      up(e);
      oncollapse();
      return;
    }
    onresize(clamp(raw));
  }
  function up(e: PointerEvent) {
    if (!drag) return;
    (e.currentTarget as HTMLElement).releasePointerCapture?.(e.pointerId);
    drag = null;
    active = false;
    ondragging?.(false);
  }
  function key(e: KeyboardEvent) {
    const step = e.shiftKey ? 40 : 10;
    const dir = invert ? -1 : 1;
    let v: number | null = null;
    if (e.key === 'ArrowLeft') v = value - step * dir;
    else if (e.key === 'ArrowRight') v = value + step * dir;
    else if (e.key === 'Home') v = min;
    else if (e.key === 'End') v = max;
    if (v === null) return;
    e.preventDefault();
    onresize(clamp(v));
  }
</script>

<!-- A focusable separator is the ARIA window-splitter pattern. -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
<div
  class="resizer"
  class:active
  role="separator"
  aria-orientation="vertical"
  aria-label={label}
  aria-valuenow={Math.round(value)}
  aria-valuemin={min}
  aria-valuemax={max}
  tabindex="0"
  onpointerdown={down}
  onpointermove={move}
  onpointerup={up}
  onpointercancel={up}
  ondblclick={() => onresize(defaultValue)}
  onkeydown={key}
></div>

<style>
  .resizer {
    position: relative;
    width: 8px;
    margin: 0 -4px;
    flex: none;
    z-index: 5;
    cursor: col-resize;
    touch-action: none;
    align-self: stretch;
  }
  .resizer::after {
    content: '';
    position: absolute;
    top: 24px;
    bottom: 24px;
    left: 3px;
    width: 2px;
    border-radius: 2px;
    background: var(--accent);
    opacity: 0;
    transition: opacity 0.12s;
  }
  .resizer:hover::after,
  .resizer:focus-visible::after,
  .resizer.active::after {
    opacity: 0.7;
  }
  .resizer:focus-visible {
    outline: none;
  }
</style>
