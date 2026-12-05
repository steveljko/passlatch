// Chrome's offscreen document: the background asks it to clear the clipboard.
import { ext } from './lib/browser';
import { clearClipboardHere } from './lib/clear';
import type { Message } from './lib/messages';

ext.runtime.onMessage.addListener((msg: Message, sender, reply) => {
  if (sender.id !== ext.runtime.id || msg.type !== 'offscreen-clear') return;
  reply(clearClipboardHere());
});
