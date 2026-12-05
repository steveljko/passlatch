// WebAuthn glue: convert the server's JSON options, add the PRF extension,
// and serialise credentials for the server without the PRF output (that
// stays on the device: it is a key).
import { concat, fromBase64url, randomBytes, toBase64url, utf8 } from '../crypto/bytes';
import { PRF_SALT } from '../crypto/device';

type Json = Record<string, unknown>;

const buf = (s: unknown): ArrayBuffer => {
  const b = fromBase64url(String(s));
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
};
const b64u = (b: ArrayBuffer | null | undefined): string | undefined => (b ? toBase64url(new Uint8Array(b)) : undefined);

const prfExt = () => ({ prf: { eval: { first: PRF_SALT as BufferSource } } });

export function creationOptions(options: Json): PublicKeyCredentialCreationOptions {
  const pk = (options.publicKey ?? options) as Json;
  const user = pk.user as Json;
  return {
    ...(pk as unknown as PublicKeyCredentialCreationOptions),
    challenge: buf(pk.challenge),
    user: { ...(user as unknown as PublicKeyCredentialUserEntity), id: buf(user.id) },
    excludeCredentials: ((pk.excludeCredentials as Json[] | undefined) ?? []).map((c) => ({ ...(c as unknown as PublicKeyCredentialDescriptor), id: buf(c.id) })),
    extensions: { ...((pk.extensions as object) ?? {}), ...prfExt() } as AuthenticationExtensionsClientInputs,
  };
}

export function requestOptions(options: Json): PublicKeyCredentialRequestOptions {
  const pk = (options.publicKey ?? options) as Json;
  return {
    ...(pk as unknown as PublicKeyCredentialRequestOptions),
    challenge: buf(pk.challenge),
    allowCredentials: ((pk.allowCredentials as Json[] | undefined) ?? []).map((c) => ({ ...(c as unknown as PublicKeyCredentialDescriptor), id: buf(c.id) })),
    extensions: { ...((pk.extensions as object) ?? {}), ...prfExt() } as AuthenticationExtensionsClientInputs,
  };
}

/** The PRF output for PRF_SALT, if the authenticator gave one. */
export function prfOutput(cred: PublicKeyCredential): Uint8Array | null {
  const r = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer | Uint8Array } } };
  const first = r.prf?.results?.first;
  return first ? new Uint8Array(first instanceof Uint8Array ? first : new Uint8Array(first)) : null;
}

export function prfEnabled(cred: PublicKeyCredential): boolean {
  const r = cred.getClientExtensionResults() as { prf?: { enabled?: boolean; results?: unknown } };
  return !!(r.prf?.enabled || r.prf?.results);
}

/** Serialise for go-webauthn. clientExtensionResults deliberately omits prf. */
export function credentialJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: b64u(r.clientDataJSON) };
  if ('attestationObject' in r && r.attestationObject) {
    response.attestationObject = b64u(r.attestationObject);
    response.transports = typeof r.getTransports === 'function' ? r.getTransports() : [];
  } else {
    response.authenticatorData = b64u(r.authenticatorData);
    response.signature = b64u(r.signature);
    response.userHandle = b64u(r.userHandle);
  }
  return {
    id: cred.id,
    rawId: b64u(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    response,
    clientExtensionResults: {},
  };
}

/** A local assertion (no server) to get the PRF output of one of these credentials. */
export async function localPrf(rawIds: string[]): Promise<{ rawId: string; prf: Uint8Array } | null> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: concat(utf8('passlatch-local'), randomBytes(32)) as BufferSource,
      allowCredentials: rawIds.map((id) => ({ type: 'public-key', id: buf(id) })),
      userVerification: 'required',
      timeout: 60_000,
      extensions: prfExt() as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) return null;
  const prf = prfOutput(cred);
  return prf ? { rawId: b64u(cred.rawId)!, prf } : null;
}

export const webauthnAvailable = (): boolean => typeof window !== 'undefined' && !!window.PublicKeyCredential;
