import { ext } from './browser';

/** Open the Touch ID window near the browser window, then close the popup. */
export async function openTouchIdWindow(): Promise<void> {
  const width = 380;
  const height = 300;
  const cur = await ext.windows.getLastFocused().catch(() => null);
  const left = cur?.left !== undefined && cur.width ? Math.round(cur.left + (cur.width - width) / 2) : undefined;
  const top = cur?.top !== undefined && cur.height ? Math.round(cur.top + Math.min(160, (cur.height - height) / 2)) : undefined;
  await ext.windows.create({ url: ext.runtime.getURL('touchid.html'), type: 'popup', width, height, left, top, focused: true });
}
