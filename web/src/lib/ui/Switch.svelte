<script lang="ts">
  let { checked = $bindable(false), label, disabled = false, onchange }: { checked: boolean; label: string; disabled?: boolean; onchange?: (v: boolean) => void } = $props();
</script>

<button
  type="button"
  role="switch"
  aria-checked={checked}
  aria-label={label}
  {disabled}
  class:on={checked}
  onclick={() => {
    checked = !checked;
    onchange?.(checked);
  }}
>
  <span></span>
</button>

<style>
  button {
    position: relative;
    width: 34px;
    height: 20px;
    border-radius: 999px;
    background: var(--faint);
    flex: none;
    transition: background 0.15s;
  }
  button.on {
    background: var(--accent);
  }
  button:disabled {
    opacity: 0.4;
  }
  span {
    position: absolute;
    top: 2px;
    left: 2px;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: var(--surface);
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.2);
    transition: transform 0.15s;
  }
  .on span {
    transform: translateX(14px);
  }
</style>
