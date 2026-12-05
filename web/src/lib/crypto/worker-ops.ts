// The slow operations: Argon2id for the wrapping key and the OPAQUE steps
// that run the OPAQUE key-stretching function. They run in a Web Worker in
// the browser (worker.ts) and directly in tests.
import * as opaque from '@serenity-kit/opaque';
import { b64ToB64url, b64urlToB64 } from './bytes';
import { fromBase64 } from './bytes';
import { argon2id, deriveWrappingKey, passwordBytes, type KdfParams } from './kdf';
import { initSodium } from './sodium';

/**
 * OPAQUE (RFC 9807) as the server runs it: ristretto255 OPRF and 3DH with
 * SHA-512, client identity = normalised email, server identity unset (so
 * the server public key), empty context. The key-stretching function is
 * client-only but must never change, or existing accounts cannot sign in.
 */
export const OPAQUE_KSF = 'memory-constrained' as const;

export type Op =
  | { op: 'wrapping-key'; password: string; secretKey: Uint8Array; kdf: KdfParams }
  | { op: 'argon2id'; password: string; kdf: KdfParams }
  | { op: 'argon2-kdbx'; variant: 'd' | 'id'; password: Uint8Array; salt: Uint8Array; t: number; m: number; p: number; version: number }
  | { op: 'opaque-register-start'; password: string }
  | { op: 'opaque-register-finish'; password: string; state: string; response: string; email: string }
  | { op: 'opaque-login-start'; password: string }
  | { op: 'opaque-login-finish'; password: string; state: string; response: string; email: string };

export interface OpResult {
  'wrapping-key': Uint8Array;
  argon2id: Uint8Array;
  'argon2-kdbx': Uint8Array;
  'opaque-register-start': { state: string; request: string };
  'opaque-register-finish': { record: string };
  'opaque-login-start': { state: string; request: string };
  'opaque-login-finish': { ke3: string } | null;
}

let ready: Promise<void> | null = null;
const init = () => (ready ??= Promise.all([initSodium(), opaque.ready]).then(() => undefined));

// All OPAQUE messages cross this boundary as standard base64 (server form).
export async function runOp(m: Op): Promise<unknown> {
  await init();
  switch (m.op) {
    case 'wrapping-key':
      return deriveWrappingKey(m.password, m.secretKey, m.kdf);
    case 'argon2id':
      return argon2id(passwordBytes(m.password), fromBase64(m.kdf.salt), m.kdf);
    case 'argon2-kdbx': {
      // KeePass files may use Argon2d, which libsodium lacks.
      const { argon2d, argon2id: a2id } = await import('@noble/hashes/argon2.js');
      return (m.variant === 'd' ? argon2d : a2id)(m.password, m.salt, { t: m.t, m: m.m, p: m.p, version: m.version, dkLen: 32 });
    }
    case 'opaque-register-start':
    case 'opaque-login-start': {
      const r = m.op === 'opaque-register-start' ? opaque.client.startRegistration({ password: m.password }) : null;
      if (r) return { state: r.clientRegistrationState, request: b64urlToB64(r.registrationRequest) };
      const l = opaque.client.startLogin({ password: m.password });
      return { state: l.clientLoginState, request: b64urlToB64(l.startLoginRequest) };
    }
    case 'opaque-register-finish': {
      const r = opaque.client.finishRegistration({
        password: m.password,
        clientRegistrationState: m.state,
        registrationResponse: b64ToB64url(m.response),
        identifiers: { client: m.email },
        keyStretching: OPAQUE_KSF,
      });
      return { record: b64urlToB64(r.registrationRecord) };
    }
    case 'opaque-login-finish': {
      const r = opaque.client.finishLogin({
        password: m.password,
        clientLoginState: m.state,
        loginResponse: b64ToB64url(m.response),
        identifiers: { client: m.email },
        keyStretching: OPAQUE_KSF,
      });
      return r ? { ke3: b64urlToB64(r.finishLoginRequest) } : null;
    }
  }
}
