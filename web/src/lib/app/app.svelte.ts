// App state: which screen is showing, the server's capabilities, who is
// signed in, and the sign-in / unlock / lock / sign-out flows.
import { api, ApiError, call, on, setCsrf, type KeyMaterial, type ServerInfo, type Session, type User } from '../api/client';
import { fromBase64, toBase64, wipe } from '../crypto/bytes';
import { getMeta, openWithDeviceKey, openWithPrf, prfDerive, setMeta, storedSecretKey, storeWithDeviceKey, storeWithPrf, forgetSecretKey, type StoredSecretKey } from '../crypto/device';
import { openPacked, sealPacked } from '../crypto/aead';
import { formatSecretKey } from '../crypto/secretkey';
import { slow } from '../crypto/slow';
import { unwrapVaultKey } from '../crypto/keys';
import type { KdfParams } from '../crypto/kdf';
import { keys } from '../crypto/session';
import { VaultCache } from '../vault/cache';
import { vault } from '../vault/store.svelte';
import { changeMasterPassword, normalizeEmail, opaqueLogin, openWithVaultKey, unlockWithPassword, WrongSecretKey } from './account';
import { credentialJSON, creationOptions, localPrf, prfEnabled, prfOutput, requestOptions } from './webauthn';
import { toBase64url } from '../crypto/bytes';
import { startAutoLock, stopAutoLock } from './autolock';
import { clearClipboardNow } from './clipboard';

export type Screen = 'boot' | 'setup' | 'signin' | 'signup' | 'unlock' | 'vault' | 'unreachable';

export class NeedSecretKey extends Error {
  constructor() {
    super('Enter your Secret Key to finish signing in on this device.');
    this.name = 'NeedSecretKey';
  }
}

const AD_PRF_VAULT = 'passlatch/v1/prf-vault-key/';
const AD_PRF_SECRET = 'passlatch/v1/prf-secret-key/';

/** The passkey cannot produce the PRF secret that unlocks the vault. */
export class PasskeyCannotUnlock extends Error {
  constructor() {
    super('This passkey can’t unlock your vault in this browser. Sign in with your master password instead.');
  }
}
const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('passlatch') : null;

interface Pending {
  email: string;
  password: string;
  secretKey: Uint8Array | null;
  session: Session;
}

class App {
  screen = $state<Screen>('boot');
  info = $state.raw<ServerInfo | null>(null);
  user = $state.raw<User | null>(null);
  mfaPending = $state(false);
  /** Second factors offered for the pending sign-in: 'passkey', 'totp'. */
  mfaMethods = $state<string[]>([]);
  /** Just created the account: the vault shows a welcome with import and passkey. */
  welcome = $state(false);
  /** The wrapped key bundle (ciphertext, same as the server holds). */
  km: KeyMaterial | null = null;
  #pending: Pending | null = null;
  #cache: VaultCache | null = null;

  constructor() {
    on('unauthorized', () => void this.signedOutElsewhere());
    on('setup', () => (this.screen = 'setup'));
    channel?.addEventListener('message', (e: MessageEvent<{ type: string }>) => {
      if (e.data?.type === 'signed-out') void this.signedOutElsewhere(false);
      if (e.data?.type === 'locked' && this.screen === 'vault') this.lock(false);
    });
  }

  get multi(): boolean {
    return this.info?.mode === 'multi';
  }
  get isAdmin(): boolean {
    return this.multi && this.user?.role === 'admin';
  }

  async boot(): Promise<void> {
    try {
      const st = await call(api.GET('/setup/status'));
      if (st.needsSetup) {
        this.screen = 'setup';
        return;
      }
      this.info = await call(api.GET('/server-info'));
    } catch (err) {
      if (err instanceof ApiError && err.isNetwork) return this.bootOffline();
      throw err;
    }
    try {
      const s = await call(api.GET('/session'));
      if (s.mfaRequired) {
        await call(api.POST('/auth/logout')).catch(() => undefined);
        await this.#toSignIn();
        return;
      }
      setCsrf(s.csrfToken);
      this.user = s.user;
      this.km = await call(api.GET('/account/keys'));
      await this.#remember();
      this.screen = 'unlock';
    } catch {
      await this.#toSignIn();
    }
  }

  /** No network: unlock from the offline cache if this device has one. */
  async bootOffline(): Promise<void> {
    const last = await getMeta<{ userId: string; email: string; role: string }>('lastUser').catch(() => undefined);
    if (!last) {
      this.screen = 'unreachable';
      return;
    }
    const cache = new VaultCache(last.userId);
    const km = await cache.get<KeyMaterial>('keys');
    if (!km) {
      this.screen = 'unreachable';
      return;
    }
    this.#cache = cache;
    this.km = km;
    this.user = { id: last.userId, email: last.email, role: last.role as User['role'] };
    this.screen = 'unlock';
  }

  async #remember(): Promise<void> {
    if (!this.user || !this.km) return;
    await setMeta('lastUser', { userId: this.user.id, email: this.user.email, role: this.user.role });
    await setMeta('email', this.user.email);
    this.#cache ??= new VaultCache(this.user.id!);
    await this.#cache.set('keys', this.km);
  }

  rememberedEmail(): Promise<string | undefined> {
    return getMeta<string>('email').catch(() => undefined);
  }

  secretKeyOnDevice(email: string): Promise<StoredSecretKey | undefined> {
    return storedSecretKey(normalizeEmail(email)).catch(() => undefined);
  }

  /** Step 1 of sign-in: OPAQUE. Returns 'mfa' when a passkey is needed next. */
  async signIn(email: string, password: string, secretKey: Uint8Array | null): Promise<'mfa' | 'done'> {
    email = normalizeEmail(email);
    const deviceId = await getMeta<string>('device:' + email).catch(() => undefined);
    const session = await opaqueLogin(email, password, { deviceId, deviceName: deviceName() });
    setCsrf(session.csrfToken);
    await setMeta('device:' + email, session.deviceId);
    this.#pending = { email, password, secretKey, session };
    if (session.mfaRequired) {
      this.mfaPending = true;
      this.mfaMethods = session.mfaMethods?.length ? session.mfaMethods : ['passkey'];
      return 'mfa';
    }
    await this.#finishSignIn(session, null);
    return 'done';
  }

  /**
   * Sign in with a passkey alone: it proves who you are (with Touch ID or a
   * device PIN), and its PRF output unwraps the vault key and the Secret Key
   * the server keeps for it. No master password, Secret Key or second factor.
   */
  async signInWithPasskey(): Promise<void> {
    const remembered = await getMeta<string>('email').catch(() => undefined);
    const deviceId = remembered ? await getMeta<string>('device:' + remembered).catch(() => undefined) : undefined;
    const o = await call(api.POST('/auth/passkey/options', { body: {} }));
    const publicKey = { ...requestOptions(o.options as Record<string, unknown>), userVerification: 'required' as const };
    const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
    if (!cred) throw new Error('No passkey was used.');
    const prf = prfOutput(cred);
    // Without PRF nothing can be unwrapped: stop before the server signs in.
    if (!prf) throw new PasskeyCannotUnlock();
    const rawId = toBase64url(new Uint8Array(cred.rawId));
    try {
      const r = await call(api.POST('/auth/passkey/finish', { body: { ceremonyId: o.ceremonyId, credential: credentialJSON(cred), deviceId, deviceName: deviceName() } }));
      const session = r.session!;
      setCsrf(session.csrfToken);
      let vaultKey: Uint8Array;
      let sk: Uint8Array;
      const kv = prfDerive(prf, 'vault-key');
      const ks = prfDerive(prf, 'server-secret-key');
      try {
        vaultKey = openPacked(kv, fromBase64(r.prfWrappedKey!), AD_PRF_VAULT + rawId);
        sk = openPacked(ks, fromBase64(r.prfWrappedSecretKey!), AD_PRF_SECRET + rawId);
      } catch {
        void call(api.POST('/auth/logout')).catch(() => undefined);
        setCsrf(null);
        throw new PasskeyCannotUnlock();
      } finally {
        wipe(kv);
        wipe(ks);
      }
      const email = normalizeEmail(session.user!.email!);
      this.user = session.user!;
      this.km = session.keys ?? (await call(api.GET('/account/keys')));
      openWithVaultKey(this.km, vaultKey, sk);
      await setMeta('device:' + email, session.deviceId);
      // Kept like after a password sign-in, so the master password also
      // unlocks this device; the passkey unlocks it too.
      await storeWithDeviceKey(email, sk);
      wipe(sk);
      await this.#remember();
      await this.#cachePrf(rawId, r.prfWrappedKey!);
      await this.#enterVault();
    } finally {
      wipe(prf);
    }
  }

  /** Step 2: passkey or security key. */
  async completeMfa(): Promise<void> {
    if (!this.#pending) throw new Error('nothing to complete');
    const o = await call(api.POST('/webauthn/login/options', { body: {} }));
    const cred = (await navigator.credentials.get({ publicKey: requestOptions(o.options as Record<string, unknown>) })) as PublicKeyCredential | null;
    if (!cred) throw new Error('No passkey was used.');
    const r = await call(api.POST('/webauthn/login/finish', { body: { ceremonyId: o.ceremonyId, credential: credentialJSON(cred) } }));
    if (!r.session) throw new Error('unexpected response');
    setCsrf(r.session.csrfToken);
    const prf = prfOutput(cred);
    const rawId = toBase64url(new Uint8Array(cred.rawId));
    await this.#finishSignIn(r.session, prf ? { prf, rawId, prfWrappedKey: r.prfWrappedKey ?? null } : null);
  }

  /** Step 2: a code from an authenticator app. */
  async completeTotp(code: string): Promise<void> {
    if (!this.#pending) throw new Error('nothing to complete');
    const session = await call(api.POST('/auth/totp', { body: { code } }));
    setCsrf(session.csrfToken);
    this.#pending.session = session;
    await this.#finishSignIn(session, null);
  }

  /** Called with the Secret Key after NeedSecretKey. */
  async provideSecretKey(secretKey: Uint8Array): Promise<void> {
    if (!this.#pending) throw new Error('nothing to complete');
    this.#pending.secretKey = secretKey;
    await this.#finishSignIn(this.#pending.session, null);
  }

  async #finishSignIn(session: Session, passkey: { prf: Uint8Array; rawId: string; prfWrappedKey: string | null } | null): Promise<void> {
    const p = this.#pending!;
    this.user = session.user;
    this.km = session.keys ?? (await call(api.GET('/account/keys')));
    let sk = p.secretKey;
    const stored = await storedSecretKey(p.email).catch(() => undefined);
    if (!sk && stored) {
      if (stored.kind === 'device') sk = await openWithDeviceKey(stored).catch(() => null);
      else if (passkey && stored.credentialId === passkey.rawId) sk = await openWithPrf(stored, passkey.prf).catch(() => null);
    }
    if (!sk) throw new NeedSecretKey();
    await unlockWithPassword(this.km, p.password, sk);
    // Keep the Secret Key on this device, behind the passkey's PRF when there is one.
    if (passkey) await storeWithPrf(p.email, sk, passkey.prf, passkey.rawId);
    else if (!stored || p.secretKey) await storeWithDeviceKey(p.email, sk);
    this.#pending = null;
    this.mfaPending = false;
    await this.#remember();
    if (passkey?.prfWrappedKey) await this.#cachePrf(passkey.rawId, passkey.prfWrappedKey);
    if (passkey) wipe(passkey.prf);
    await this.#enterVault();
  }

  cancelSignIn(): void {
    this.#pending = null;
    this.mfaPending = false;
    void call(api.POST('/auth/logout')).catch(() => undefined);
    setCsrf(null);
  }

  async #enterVault(): Promise<void> {
    await vault.open(this.user!.id!, this.user!.email!);
    this.screen = 'vault';
    startAutoLock(() => this.lock());
  }

  async #prfMap(): Promise<Record<string, string>> {
    return (await this.#cache?.get<Record<string, string>>('prf').catch(() => undefined)) ?? {};
  }

  async #cachePrf(rawId: string, wrapped: string): Promise<void> {
    await this.#cache?.set('prf', { ...(await this.#prfMap()), [rawId]: wrapped });
  }

  async canUnlockWithPasskey(): Promise<boolean> {
    return Object.keys(await this.#prfMap()).length > 0 && !!window.PublicKeyCredential;
  }

  async unlockWithPassword(password: string, secretKeyInput?: Uint8Array): Promise<void> {
    const email = this.user!.email!;
    let sk = secretKeyInput ?? null;
    if (!sk) {
      const rec = await storedSecretKey(email).catch(() => undefined);
      if (rec?.kind === 'device') sk = await openWithDeviceKey(rec);
    }
    if (!sk) throw new NeedSecretKey();
    await unlockWithPassword(this.km!, password, sk);
    if (secretKeyInput) await storeWithDeviceKey(email, sk);
    await this.#enterVault();
  }

  async unlockWithPasskey(): Promise<void> {
    const map = await this.#prfMap();
    const got = await localPrf(Object.keys(map));
    if (!got || !map[got.rawId]) throw new Error('This passkey cannot unlock the vault on this device.');
    const k = prfDerive(got.prf, 'vault-key');
    let vaultKey: Uint8Array;
    try {
      vaultKey = openPacked(k, fromBase64(map[got.rawId]!), AD_PRF_VAULT + got.rawId);
    } catch {
      throw new WrongSecretKey();
    } finally {
      wipe(k);
    }
    const rec = await storedSecretKey(this.user!.email!);
    let sk: Uint8Array | null = null;
    if (rec?.kind === 'prf' && rec.credentialId === got.rawId) sk = await openWithPrf(rec, got.prf);
    else if (rec?.kind === 'device') sk = await openWithDeviceKey(rec);
    wipe(got.prf);
    if (!sk) {
      wipe(vaultKey);
      throw new NeedSecretKey();
    }
    openWithVaultKey(this.km!, vaultKey, sk);
    await this.#enterVault();
  }

  /** Wipe keys and decrypted items; keep the session so unlocking is local. */
  lock(broadcast = true): void {
    if (this.screen !== 'vault') return;
    stopAutoLock();
    keys.lock();
    void clearClipboardNow();
    this.screen = 'unlock';
    if (broadcast) channel?.postMessage({ type: 'locked' });
  }

  async signOut(): Promise<void> {
    await call(api.POST('/auth/logout')).catch(() => undefined);
    channel?.postMessage({ type: 'signed-out' });
    await this.signedOutElsewhere(false);
  }

  async signedOutElsewhere(_fromServer = true): Promise<void> {
    stopAutoLock();
    keys.lock(true);
    void clearClipboardNow();
    setCsrf(null);
    this.user = null;
    this.km = null;
    this.#pending = null;
    this.mfaPending = false;
    void this.#cache?.close();
    this.#cache = null;
    if (this.screen !== 'setup') await this.#toSignIn();
  }

  /** Where sign-in starts: the remembered email, and whether this device
   *  already holds its Secret Key. Worked out before the screen shows, so
   *  it opens on the right step instead of jumping there. */
  signInStart = $state<{ email: string; knownDevice: boolean } | null>(null);

  async #toSignIn(): Promise<void> {
    const email = await this.rememberedEmail();
    this.signInStart = email ? { email, knownDevice: !!(await this.secretKeyOnDevice(email)) } : null;
    // An invite link opens sign-up directly rather than after a sign-in frame.
    this.screen = typeof location !== 'undefined' && new URLSearchParams(location.search).get('invite') ? 'signup' : 'signin';
  }

  // ---- account actions (settings) ----

  async reauth(password: string): Promise<void> {
    const s = await opaqueLogin(this.user!.email!, password);
    setCsrf(s.csrfToken);
  }

  async changePassword(current: string, next: string): Promise<void> {
    this.km = await changeMasterPassword(this.user!.email!, this.km!, current, next);
    await this.#remember();
  }

  async deleteAccount(password: string): Promise<void> {
    await this.reauth(password);
    await call(api.DELETE('/account'));
    const id = this.user!.id!;
    await forgetSecretKey(this.user!.email!);
    await this.signedOutElsewhere(false);
    await VaultCache.destroy(id);
    await setMeta('lastUser', undefined);
  }

  /** Check the master password locally (no server round trip). */
  async verifyPassword(password: string): Promise<boolean> {
    const km = this.km!;
    const wk = await slow({ op: 'wrapping-key', password, secretKey: keys.secretKey(), kdf: km.kdfParams as KdfParams });
    try {
      wipe(unwrapVaultKey(wk, fromBase64(km.wrappedVaultKey)));
      return true;
    } catch {
      return false;
    } finally {
      wipe(wk);
    }
  }

  formattedSecretKey(): string {
    return formatSecretKey(keys.secretKey());
  }

  async addPasskey(name: string): Promise<{ prf: boolean }> {
    const o = await call(api.POST('/webauthn/register/options', { body: {} }));
    const cred = (await navigator.credentials.create({ publicKey: creationOptions(o.options as Record<string, unknown>) })) as PublicKeyCredential | null;
    if (!cred) throw new Error('No passkey was created.');
    const rawId = toBase64url(new Uint8Array(cred.rawId));
    let prf = prfOutput(cred);
    if (!prf && prfEnabled(cred)) prf = (await localPrf([rawId]).catch(() => null))?.prf ?? null;
    let prfWrappedKey: string | undefined;
    if (prf) {
      const k = prfDerive(prf, 'vault-key');
      prfWrappedKey = toBase64(sealPacked(k, keys.vaultKey(), AD_PRF_VAULT + rawId));
      wipe(k);
    }
    await call(api.POST('/webauthn/register/finish', { body: { ceremonyId: o.ceremonyId, name, credential: credentialJSON(cred), ...(prfWrappedKey ? { prfWrappedKey } : {}) } }));
    if (prf && prfWrappedKey) {
      await storeWithPrf(this.user!.email!, keys.secretKey(), prf, rawId);
      await this.#cachePrf(rawId, prfWrappedKey);
      wipe(prf);
    }
    return { prf: !!prfWrappedKey };
  }

  /** Authenticator app setup: a fresh login, then a new secret to scan. */
  async startTotpSetup(password: string) {
    await this.reauth(password);
    return call(api.POST('/account/totp/setup'));
  }

  async confirmTotp(setupToken: string, code: string): Promise<void> {
    await call(api.PUT('/account/totp', { body: { setupToken, code } }));
  }

  async disableTotp(password: string): Promise<void> {
    await this.reauth(password);
    await call(api.DELETE('/account/totp'));
  }

  /**
   * Let a passkey sign in on its own: confirm the master password, ask the
   * passkey for its PRF output, and give the server the vault key and the
   * Secret Key wrapped with keys from it.
   */
  async allowPasskeySignIn(id: string, credentialId: string, password: string): Promise<void> {
    await this.reauth(password);
    const got = await localPrf([credentialId]);
    if (!got) throw new PasskeyCannotUnlock();
    const kv = prfDerive(got.prf, 'vault-key');
    const ks = prfDerive(got.prf, 'server-secret-key');
    const prfWrappedKey = toBase64(sealPacked(kv, keys.vaultKey(), AD_PRF_VAULT + got.rawId));
    const prfWrappedSecretKey = toBase64(sealPacked(ks, keys.secretKey(), AD_PRF_SECRET + got.rawId));
    wipe(kv);
    wipe(ks);
    wipe(got.prf);
    await call(api.PUT('/webauthn/credentials/{id}/sign-in', { params: { path: { id } }, body: { prfWrappedKey, prfWrappedSecretKey } }));
    await this.#cachePrf(got.rawId, prfWrappedKey);
  }

  async stopPasskeySignIn(id: string): Promise<void> {
    await call(api.DELETE('/webauthn/credentials/{id}/sign-in', { params: { path: { id } } }));
  }

  async removePasskey(id: string, password: string): Promise<void> {
    await this.reauth(password);
    await call(api.DELETE('/webauthn/credentials/{id}', { params: { path: { id } } }));
    // The removed passkey may have protected this device's copy of the Secret Key.
    const rec = await storedSecretKey(this.user!.email!);
    if (rec?.kind === 'prf') await storeWithDeviceKey(this.user!.email!, keys.secretKey());
  }
}

function deviceName(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const os = /Mac OS X/.test(ua) ? 'macOS' : /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${browser} on ${os}` : browser;
}

export const app = new App();
