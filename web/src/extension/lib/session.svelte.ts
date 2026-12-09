// The extension's sign-in state. It mirrors the web app's sign-in, but keeps
// the server token and the unlocked keys in storage.session, so the popup
// can close and reopen without asking again until the vault locks.
import { api, call, on, type KeyMaterial, type Session } from '../../lib/api/client';
import { normalizeEmail, opaqueLogin, openWithVaultKey, unlockWithPassword, WrongCredentials, WrongSecretKey } from '../../lib/app/account';
import { fromBase64, toBase64, wipe } from '../../lib/crypto/bytes';
import { getMeta, openWithDeviceKey, setMeta, storedSecretKey, storeWithDeviceKey } from '../../lib/crypto/device';
import { parseSecretKey } from '../../lib/crypto/secretkey';
import { keys } from '../../lib/crypto/session';
import { vault } from '../../lib/vault/store.svelte';
import { deviceName, ext } from './browser';
import type { Message, SessionState } from './messages';
import { forgetQuick, QuickUnavailable, readRecord, setupPin, stateOf, unlockWithPin, type QuickState, type Unwrapped } from './quick';
import { loadSettings, originPattern } from './settings';
import { setServer, setToken } from './transport';

/** 'pin': signed in or unlocked with the master password, and no PIN yet:
 *  the popup offers to set one. */
export type Status = 'loading' | 'setup' | 'permission' | 'signin' | 'mfa' | 'secret' | 'locked' | 'pin' | 'open';

/** Shown when a sign-in needs the Secret Key and this browser has none. */
export class NeedSecretKey extends Error {}

interface Pending {
  email: string;
  password: string;
  secretKey: Uint8Array | null;
  session: Session;
}

const store = ext.storage.session;

async function state(): Promise<SessionState> {
  return (await store.get(null)) as SessionState;
}

class ExtSession {
  status = $state<Status>('loading');
  email = $state('');
  server = $state('');
  mfaMethods = $state<string[]>([]);
  /** Why the vault locked, when it was not the user. */
  notice = $state<string | null>(null);
  /** PIN unlock, for the locked screen. */
  quick = $state<QuickState>({ pin: false });

  #pending: Pending | null = null;
  #touchOnOpen = true;
  #offerPin = false;
  #auth: SessionState['auth'] | null = null;

  /**
   * Find out where things stand. `touch: false` for pages that open on
   * their own (the save bar), so they do not hold off auto-lock.
   * `offerPin` (the popup) offers to set a PIN after the master password.
   */
  async init(opts: { touch?: boolean; offerPin?: boolean } = {}): Promise<void> {
    this.#touchOnOpen = opts.touch !== false;
    this.#offerPin = opts.offerPin === true;
    const settings = await loadSettings();
    this.server = settings.server;
    if (!settings.server) {
      this.status = 'setup';
      return;
    }
    setServer(settings.server);
    if (!(await this.hasPermission())) {
      this.status = 'permission';
      return;
    }
    await this.#resume();
  }

  /** Whether the browser still lets the extension talk to the server. */
  hasPermission(): Promise<boolean> {
    return ext.permissions.contains({ origins: [originPattern(this.server)] }).catch(() => false);
  }

  /** Ask again; must run straight from a click. */
  requestPermission(): Promise<boolean> {
    return ext.permissions.request({ origins: [originPattern(this.server)] }).then(
      async (ok) => {
        if (ok) await this.#resume();
        return ok;
      },
      () => false,
    );
  }

  /**
   * After a request failed without an answer: find out why, in words. Asks
   * the server's public info page, which needs no sign-in.
   */
  async diagnose(): Promise<string> {
    if (!(await this.hasPermission())) {
      this.status = 'permission';
      return `The extension is no longer allowed to reach ${this.server}. Allow it again below.`;
    }
    const r = await fetch(this.server + '/api/v1/server-info', { credentials: 'omit', cache: 'no-store' }).catch((e: unknown) => e);
    if (r instanceof Response && r.ok) return `${this.server} answers, but this request failed. Try again; if it keeps failing, reload the extension.`;
    if (r instanceof Response) return `${this.server} answered with an error (${r.status}). Is that the passlatch server?`;
    return `Cannot reach ${this.server}. Check that the server is running and that this computer can reach it (the address is under Settings).`;
  }

  async #resume(): Promise<void> {
    on('unauthorized', () => void this.#ended());
    ext.storage.onChanged.addListener((changes, area) => {
      // The background locks by removing the keys (auto-lock, screen lock).
      if (area === 'session' && 'keys' in changes && !changes.keys!.newValue && (this.status === 'open' || this.status === 'pin')) this.#lockHere();
    });
    const s = await state();
    this.email = s.auth?.email ?? (await getMeta<string>('email').catch(() => undefined)) ?? '';
    if (s.auth && s.keys) {
      this.#auth = s.auth;
      setToken(s.auth.token);
      keys.set({
        vaultKey: fromBase64(s.keys.vaultKey),
        secretKey: fromBase64(s.keys.secretKey),
        priv: s.keys.kemSeed && s.keys.sigSeed ? { kemSeed: fromBase64(s.keys.kemSeed), sigSeed: fromBase64(s.keys.sigSeed) } : null,
      });
      if (this.#touchOnOpen) await this.touch();
      this.status = 'open';
      void vault.open(s.auth.userId, s.auth.email, { offlineCache: false });
      return;
    }
    if (s.auth) {
      this.#auth = s.auth;
      setToken(s.auth.token);
      await this.refreshQuick();
      this.status = 'locked';
      return;
    }
    this.status = 'signin';
  }

  /** Whether this browser keeps the Secret Key for email. */
  async hasSecretKey(email: string): Promise<boolean> {
    return !!(await storedSecretKey(normalizeEmail(email)).catch(() => undefined));
  }

  /** Sign in with email and master password, and the Secret Key if this browser has none. */
  async signIn(email: string, password: string, secretKeyText: string | null): Promise<void> {
    email = normalizeEmail(email);
    let sk: Uint8Array | null = null;
    if (secretKeyText) {
      const p = parseSecretKey(secretKeyText);
      if (!p.ok) throw new Error('That is not a valid Secret Key. Check it against your Emergency Kit.');
      sk = p.key;
    }
    setToken(null);
    const deviceId = await getMeta<string>('device:' + email).catch(() => undefined);
    const session = await opaqueLogin(email, password, { deviceId, deviceName: deviceName() });
    if (!session.token) throw new Error('The server did not give the extension a session. Update passlatch on the server.');
    setToken(session.token);
    await setMeta('device:' + email, session.deviceId).catch(() => undefined);
    this.#pending = { email, password, secretKey: sk, session };
    this.email = email;
    if (session.mfaRequired) {
      this.mfaMethods = session.mfaMethods ?? [];
      this.status = 'mfa';
      return;
    }
    await this.#finish(session);
  }

  /** Second step: a code from an authenticator app. */
  async completeTotp(code: string): Promise<void> {
    if (!this.#pending) throw new Error('Start again from the sign-in.');
    const session = await call(api.POST('/auth/totp', { body: { code } }));
    if (session.token) setToken(session.token);
    this.#pending.session = session;
    await this.#finish(session);
  }

  /** The Secret Key, when signIn found none on this browser. */
  async provideSecretKey(text: string): Promise<void> {
    if (!this.#pending) throw new Error('Start again from the sign-in.');
    const p = parseSecretKey(text);
    if (!p.ok) throw new Error('That is not a valid Secret Key. Check it against your Emergency Kit.');
    this.#pending.secretKey = p.key;
    await this.#finish(this.#pending.session);
  }

  async #finish(session: Session): Promise<void> {
    const p = this.#pending!;
    const token = session.token;
    if (!token) throw new Error('The server did not give the extension a session.');
    const km: KeyMaterial = session.keys ?? (await call(api.GET('/account/keys')));
    let sk = p.secretKey;
    const stored = await storedSecretKey(p.email).catch(() => undefined);
    if (!sk && stored?.kind === 'device') sk = await openWithDeviceKey(stored).catch(() => null);
    if (!sk) {
      this.status = 'secret';
      throw new NeedSecretKey();
    }
    await unlockWithPassword(km, p.password, sk);
    if (p.secretKey || !stored) await storeWithDeviceKey(p.email, sk);
    await setMeta('email', p.email).catch(() => undefined);
    this.#pending = null;
    this.#auth = { token, email: p.email, userId: session.user.id!, km };
    await store.set({ auth: this.#auth });
    await this.#saveKeys();
    this.notice = null;
    this.status = await this.#afterPassword(p.email);
    void vault.open(this.#auth.userId, p.email, { offlineCache: false });
  }

  /** Where to go after the master password: offer a PIN if there is none. */
  async #afterPassword(email: string): Promise<Status> {
    if (!this.#offerPin) return 'open';
    const r = await readRecord(email).catch(() => undefined);
    return r?.pin ? 'open' : 'pin';
  }

  /** Set a PIN with the keys of the vault just unlocked. */
  async setPin(pin: string): Promise<void> {
    const auth = this.#auth;
    if (!auth) throw new Error('Sign in first.');
    await setupPin(auth.email, auth.userId, pin, { vaultKey: keys.vaultKey(), secretKey: keys.secretKey() });
    await this.refreshQuick();
    this.status = 'open';
  }

  /** Not now: on to the vault. */
  skipPin(): void {
    if (this.status === 'pin') this.status = 'open';
  }

  /** Unlock with the master password. Signs in again if the server session ended. */
  async unlock(password: string): Promise<void> {
    const auth = this.#auth;
    if (!auth) return this.signIn(this.email, password, null);
    const alive = await call(api.GET('/session')).then(
      (s) => !s.mfaRequired,
      () => false,
    );
    if (!alive) {
      await store.remove('auth');
      this.#auth = null;
      return this.signIn(auth.email, password, null);
    }
    const stored = await storedSecretKey(auth.email).catch(() => undefined);
    const sk = stored?.kind === 'device' ? await openWithDeviceKey(stored).catch(() => null) : null;
    if (!sk) return this.signIn(auth.email, password, null);
    try {
      await unlockWithPassword(auth.km, password, sk);
    } catch (err) {
      if (err instanceof WrongSecretKey) throw new WrongCredentials();
      throw err;
    }
    await this.#saveKeys();
    this.notice = null;
    this.status = await this.#afterPassword(auth.email);
    void vault.open(auth.userId, auth.email, { offlineCache: false });
  }

  /** Re-read whether a PIN can unlock, for the locked screen. */
  async refreshQuick(): Promise<void> {
    this.quick = stateOf(this.email ? await readRecord(this.email) : undefined);
  }

  /** Unlock with keys from the PIN. Needs the server session to be alive. */
  async openWithKeys(k: Unwrapped): Promise<void> {
    const auth = this.#auth;
    if (!auth) {
      wipe(k.vaultKey, k.secretKey);
      throw new QuickUnavailable('Sign in with your master password first.');
    }
    const alive = await call(api.GET('/session')).then(
      (s) => !s.mfaRequired,
      (err: unknown) => {
        if (err instanceof Error && 'isNetwork' in err && err.isNetwork) throw err;
        return false;
      },
    );
    if (!alive) {
      wipe(k.vaultKey, k.secretKey);
      await this.#ended();
      throw new QuickUnavailable('Your session on the server ended, so sign in with your master password.');
    }
    try {
      openWithVaultKey(auth.km, k.vaultKey, k.secretKey);
    } catch {
      wipe(k.vaultKey);
      throw new QuickUnavailable('PIN unlock no longer matches your account. Unlock with your master password, then set a PIN again under Settings.');
    } finally {
      wipe(k.secretKey);
    }
    await this.#saveKeys();
    this.notice = null;
    this.status = 'open';
    void vault.open(auth.userId, auth.email, { offlineCache: false });
  }

  async unlockWithPin(pin: string): Promise<void> {
    try {
      await this.openWithKeys(await unlockWithPin(this.email, pin));
    } finally {
      await this.refreshQuick();
    }
  }

  async #saveKeys(): Promise<void> {
    const priv = keys.privateKeys();
    await store.set({
      keys: {
        vaultKey: toBase64(keys.vaultKey()),
        secretKey: toBase64(keys.secretKey()),
        ...(priv ? { kemSeed: toBase64(priv.kemSeed), sigSeed: toBase64(priv.sigSeed) } : {}),
      },
      lastUsed: Date.now(),
      lastPing: Date.now(),
    });
  }

  /** Mark the extension as in use, for auto-lock. */
  async touch(): Promise<void> {
    await store.set({ lastUsed: Date.now() });
  }

  async lock(): Promise<void> {
    await store.remove('keys');
    this.#lockHere();
    void ext.runtime.sendMessage({ type: 'clipboard-clear' } satisfies Message).catch(() => undefined);
  }

  #lockHere(): void {
    keys.lock();
    void this.refreshQuick();
    this.status = this.#auth ? 'locked' : 'signin';
  }

  async signOut(): Promise<void> {
    if (this.#auth) await call(api.POST('/auth/logout')).catch(() => undefined);
    if (this.email) await forgetQuick(this.email);
    await store.clear();
    this.#auth = null;
    this.#pending = null;
    setToken(null);
    keys.lock();
    void ext.runtime.sendMessage({ type: 'clipboard-clear' } satisfies Message).catch(() => undefined);
    this.status = 'signin';
  }

  /** Back to the first sign-in step. */
  restart(): void {
    this.#pending = null;
    this.status = this.#auth ? 'locked' : 'signin';
  }

  /** The server says the session is over (expired, signed out elsewhere). */
  async #ended(): Promise<void> {
    if (this.status !== 'open' && this.status !== 'locked' && this.status !== 'pin') return;
    await store.remove(['auth', 'keys']);
    this.#auth = null;
    setToken(null);
    keys.lock();
    this.notice = 'Your session on the server ended. Sign in again.';
    this.status = 'signin';
  }
}

export const session = new ExtSession();
