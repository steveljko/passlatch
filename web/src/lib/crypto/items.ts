// Item encryption. The whole item is one JSON document sealed with its own
// item key; the item ID and the version it is stored as are associated
// data, so a blob cannot be swapped between items or replayed as another
// version. The JSON is padded to a multiple of 256 bytes so the stored size
// says little about the content.
import { open, seal } from './aead';
import { fromUtf8, utf8, wipe } from './bytes';

const PAD = 256;
export const itemAD = (itemId: string, version: number): Uint8Array => utf8(`passlatch/v1/item/${itemId}/${version}`);

export function encryptItem<T>(itemKey: Uint8Array, itemId: string, version: number, data: T): { ciphertext: Uint8Array; nonce: Uint8Array } {
  const json = JSON.stringify(data);
  const raw = utf8(json);
  const padded = new Uint8Array(Math.ceil((raw.length + 1) / PAD) * PAD).fill(0x20);
  padded.set(raw);
  try {
    return seal(itemKey, padded, itemAD(itemId, version));
  } finally {
    wipe(raw, padded);
  }
}

export function decryptItem<T>(itemKey: Uint8Array, itemId: string, version: number, nonce: Uint8Array, ciphertext: Uint8Array): T {
  const plain = open(itemKey, nonce, ciphertext, itemAD(itemId, version));
  try {
    return JSON.parse(fromUtf8(plain)) as T;
  } finally {
    wipe(plain);
  }
}
