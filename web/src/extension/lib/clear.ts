// Empties the clipboard from a page that has no focus: the background page
// in Firefox, the offscreen document in Chrome. Both may use
// execCommand('copy') with the clipboardWrite permission.
export function clearClipboardHere(): boolean {
  const onCopy = (e: ClipboardEvent) => {
    e.clipboardData?.setData('text/plain', '');
    e.preventDefault();
  };
  document.addEventListener('copy', onCopy, { once: true });
  try {
    return document.execCommand('copy');
  } finally {
    document.removeEventListener('copy', onCopy);
  }
}
