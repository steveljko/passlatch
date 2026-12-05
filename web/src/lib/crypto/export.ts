// Encrypted export: the decrypted vault as JSON, sealed with a key derived
// (Argon2id) from a password the user picks for this file only.
import { open, seal } from './aead';
import { fromBase64, fromUtf8, toBase64, utf8, wipe } from './bytes';
import { newKdfParams, validateKdf, type KdfParams } from './kdf';
import { slow } from './slow';

const AD = 'passlatch/v1/export';

export interface EncryptedExport {
  format: 'passlatch-export';
  version: 1;
  kdf: KdfParams;
  nonce: string;
  ciphertext: string;
}

export async function encryptExport(password: string, payload: unknown): Promise<EncryptedExport> {
  const kdf = newKdfParams();
  const key = await slow({ op: 'argon2id', password, kdf });
  const plain = utf8(JSON.stringify(payload));
  try {
    const { nonce, ciphertext } = seal(key, plain, AD);
    return { format: 'passlatch-export', version: 1, kdf, nonce: toBase64(nonce), ciphertext: toBase64(ciphertext) };
  } finally {
    wipe(key, plain);
  }
}

export function isEncryptedExport(v: unknown): v is EncryptedExport {
  return !!v && typeof v === 'object' && (v as EncryptedExport).format === 'passlatch-export';
}

export async function decryptExport<T>(password: string, file: EncryptedExport): Promise<T> {
  if (file.version !== 1) throw new Error('unsupported export version');
  validateKdf(file.kdf);
  const key = await slow({ op: 'argon2id', password, kdf: file.kdf });
  try {
    const plain = open(key, fromBase64(file.nonce), fromBase64(file.ciphertext), AD);
    return JSON.parse(fromUtf8(plain)) as T;
  } finally {
    wipe(key);
  }
}
