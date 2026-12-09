// An in-memory stand-in for the passlatch server, for `npm run dev:mock`.
// It implements the same HTTP API (including OPAQUE, using the server half
// of the same library), so the app runs its real crypto and request code
// against it. It is never part of a production build.
import * as opaque from '@serenity-kit/opaque';
import { b64ToB64url, b64urlToB64 } from '../../crypto/bytes';
import { uuidv7 } from '../types';
import { base32Decode, hotp } from '../../crypto/totp';

type J = Record<string, unknown>;
type Perm = 'owner' | 'edit' | 'read';

interface MUser {
  id: string;
  email: string;
  role: 'admin' | 'user';
  status: 'active' | 'disabled';
  createdAt: string;
  record: string;
  km: J;
  creds: { id: string; rawId: string; name: string; createdAt: string; prfWrappedKey?: string }[];
  totp?: { secret: string; lastStep: number };
}

const methods = (u: MUser) => [...(u.creds.length ? ['passkey'] : []), ...(u.totp ? ['totp'] : [])];

/** The matching 30-second step within one step of now, or -1. */
function totpStep(secret: string, code: string): number {
  const key = base32Decode(secret);
  if (!key || !/^\d{6}$/.test(code)) return -1;
  const now = Math.floor(Date.now() / 30_000);
  for (const step of [now - 1, now, now + 1]) if (hotp({ secret: key, digits: 6, period: 30, algorithm: 'SHA1' }, step) === code) return step;
  return -1;
}
interface MItem {
  id: string;
  ownerId: string;
  version: number;
  ciphertext: string;
  nonce: string;
  size: number;
  createdAt: string;
  updatedAt: string;
  deletedAt?: string;
  seq: number;
}
interface MAccess {
  permission: Perm;
  wrappedItemKey: string;
  grantedBy: string;
  createdAt: string;
  seq: number;
}

export const state = {
  setupDone: true,
  mode: 'multi' as 'single' | 'multi',
  signupPolicy: 'invite' as 'open' | 'invite' | 'closed',
  serverSetup: '',
  users: new Map<string, MUser>(),
  items: new Map<string, MItem>(),
  access: new Map<string, Map<string, MAccess>>(),
  tombstones: [] as { userId: string; itemId: string; seq: number }[],
  invites: [] as { id: string; email: string; token: string; createdBy: string; createdAt: string; expiresAt: string; usedAt?: string }[],
  audit: [] as J[],
  seq: 0,
  session: null as null | { id: string; userId: string; csrf: string; mfa: boolean; createdAt: string; authAt: string; deviceId: string },
  pending: new Map<string, J>(),
};

export const origin = () => (typeof location !== 'undefined' ? location.origin : 'http://passlatch.test');
const now = () => new Date().toISOString();
const json = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), { status, headers: body === undefined ? {} : { 'content-type': 'application/json' } });
const err = (status: number, code: string, message: string, extra: J = {}) => json(status, { error: { code, message, ...extra } });
const userBy = (email: string) => [...state.users.values()].find((u) => u.email === email);
const pub = (u: MUser) => ({ id: u.id, email: u.email, role: u.role, status: u.status, createdAt: u.createdAt });
const audit = (action: string, userId?: string, extra: J = {}) => state.audit.unshift({ id: uuidv7(), action, at: now(), userId, ip: '127.0.0.1', ...extra });
const b64len = (s: string) => Math.floor((s.length * 3) / 4) - (s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0);

function sessionJSON(u: MUser, withKeys: boolean) {
  const s = state.session!;
  return {
    user: pub(u),
    sessionId: s.id,
    deviceId: s.deviceId,
    csrfToken: s.csrf,
    expiresAt: new Date(Date.now() + 12 * 3600_000).toISOString(),
    authenticatedAt: s.authAt,
    mfaRequired: s.mfa,
    ...(s.mfa ? { mfaMethods: methods(u) } : {}),
    ...(withKeys && !s.mfa ? { keys: u.km } : {}),
  };
}

function view(it: MItem, userId: string) {
  const a = state.access.get(it.id)?.get(userId);
  if (!a) return null;
  return {
    id: it.id, ownerId: it.ownerId, version: it.version, ciphertext: it.ciphertext, nonce: it.nonce, size: it.size,
    wrappedItemKey: a.wrappedItemKey, permission: a.permission, createdAt: it.createdAt, updatedAt: it.updatedAt,
    ...(it.deletedAt ? { deletedAt: it.deletedAt } : {}),
  };
}

const live = (id: string) => {
  const it = state.items.get(id);
  return it && !it.deletedAt ? it : undefined;
};

function opaqueStart(email: string, request: string, kind: string, extra: J = {}) {
  const { registrationResponse } = opaque.server.createRegistrationResponse({ serverSetup: state.serverSetup, userIdentifier: email, registrationRequest: b64ToB64url(request) });
  const id = uuidv7();
  state.pending.set(id, { kind, email, ...extra });
  return { registrationId: id, registrationResponse: b64urlToB64(registrationResponse) };
}

function createUser(email: string, record: string, km: J, role: 'admin' | 'user'): MUser {
  const u: MUser = { id: uuidv7(), email, role, status: 'active', createdAt: now(), record: b64ToB64url(record), km, creds: [] };
  state.users.set(u.id, u);
  return u;
}

async function handle(method: string, path: string, query: URLSearchParams, body: J, headers: Headers): Promise<Response> {
  const route = `${method} ${path.replace(/[0-9a-f-]{36}/g, ':id')}`;
  const ids = path.match(/[0-9a-f-]{36}/g) ?? [];

  // ---- unauthenticated ----
  switch (route) {
    case 'GET /setup/status':
      return json(200, { needsSetup: !state.setupDone });
    case 'GET /server-info':
      return json(200, {
        mode: state.mode, signupPolicy: state.signupPolicy, version: 'mock', minClientVersion: '0.1.0', publicUrl: origin(),
        features: { sharing: state.mode === 'multi', admin: state.mode === 'multi', invites: state.mode === 'multi', signup: state.mode === 'multi' && state.signupPolicy !== 'closed', webauthn: true, passkeyUnlock: true, totp: true, icons: true },
        limits: { maxItemSize: 65536, maxItemsPerUser: 10000, maxBatchItems: 500 },
        opaque: { suite: 'ristretto255-SHA512', serverPublicKey: b64urlToB64(opaque.server.getPublicKey(state.serverSetup)), clientIdentity: 'email', serverIdentity: 'none' },
      });
    case 'POST /setup/start':
      if (state.setupDone) return err(404, 'not_found', 'Not found.');
      if (body.setupToken !== 'mock') return err(403, 'setup_token', 'The setup token is not valid.');
      return json(200, opaqueStart(String(body.email).toLowerCase(), String(body.registrationRequest), 'setup'));
    case 'POST /setup': {
      if (state.setupDone) return err(404, 'not_found', 'Not found.');
      const p = state.pending.get(String(body.registrationId));
      if (!p || p.kind !== 'setup' || body.setupToken !== 'mock') return err(403, 'setup_token', 'The setup token is not valid.');
      const { registrationId: _r, registrationRecord, setupToken: _t, mode, publicUrl: _u, signupPolicy, ...km } = body;
      state.mode = (mode as typeof state.mode) ?? 'multi';
      state.signupPolicy = (signupPolicy as typeof state.signupPolicy) ?? 'invite';
      const u = createUser(String(p.email), String(registrationRecord), km, 'admin');
      state.setupDone = true;
      audit('setup.complete', u.id);
      return json(201, { user: pub(u), mode: state.mode, signupPolicy: state.signupPolicy, completedAt: now() });
    }
    case 'POST /auth/register/start': {
      const email = String(body.email).toLowerCase();
      if (state.mode !== 'multi' || state.signupPolicy === 'closed') return err(403, 'signup_closed', 'Sign-up is closed.');
      if (state.signupPolicy === 'invite') {
        const inv = state.invites.find((i) => i.token === body.inviteToken && i.email === email && !i.usedAt);
        if (!inv) return err(403, 'invite_invalid', 'This invite is not valid.');
      }
      return json(200, opaqueStart(email, String(body.registrationRequest), 'register', { invite: body.inviteToken }));
    }
    case 'POST /auth/register/finish': {
      const p = state.pending.get(String(body.registrationId));
      state.pending.delete(String(body.registrationId));
      if (!p || p.kind !== 'register') return err(400, 'bad_request', 'Unknown registration.');
      if (userBy(String(p.email))) return err(409, 'registration_failed', 'Registration failed.');
      const { registrationId: _r, registrationRecord, ...km } = body;
      const u = createUser(String(p.email), String(registrationRecord), km, 'user');
      const inv = state.invites.find((i) => i.token === p.invite);
      if (inv) inv.usedAt = now();
      audit('user.register', u.id);
      return json(201, { user: pub(u) });
    }
    case 'POST /auth/login/start': {
      const email = String(body.email).toLowerCase();
      const u = userBy(email);
      const active = u && u.status === 'active' ? u : undefined;
      const { serverLoginState, loginResponse } = opaque.server.startLogin({
        serverSetup: state.serverSetup, registrationRecord: active?.record ?? null, startLoginRequest: b64ToB64url(String(body.ke1)), userIdentifier: email, identifiers: { client: email },
      });
      const id = uuidv7();
      state.pending.set(id, { kind: 'login', email, serverLoginState, userId: active?.id });
      return json(200, { loginId: id, ke2: b64urlToB64(loginResponse) });
    }
    case 'POST /auth/login/finish': {
      const p = state.pending.get(String(body.loginId));
      state.pending.delete(String(body.loginId));
      if (!p || p.kind !== 'login') return err(401, 'login_failed', 'Sign-in failed.');
      try {
        opaque.server.finishLogin({ serverLoginState: String(p.serverLoginState), finishLoginRequest: b64ToB64url(String(body.ke3)), identifiers: { client: String(p.email) } });
      } catch {
        return err(401, 'login_failed', 'Sign-in failed.');
      }
      const u = p.userId ? state.users.get(String(p.userId)) : undefined;
      if (!u) return err(401, 'login_failed', 'Sign-in failed.');
      const t = now();
      if (state.session && state.session.userId === u.id && !state.session.mfa) state.session.authAt = t;
      else state.session = { id: uuidv7(), userId: u.id, csrf: uuidv7(), mfa: methods(u).length > 0, createdAt: t, authAt: t, deviceId: String(body.deviceId ?? uuidv7()) };
      audit('auth.login', u.id);
      return json(200, sessionJSON(u, true));
    }
  }

  // ---- signed in ----
  const s = state.session;
  const me = s ? state.users.get(s.userId) : undefined;
  if (!s || !me) return err(401, 'unauthorized', 'Not signed in.');
  if (method !== 'GET' && headers.get('X-Passlatch-CSRF') !== s.csrf) return err(403, 'csrf', 'missing or invalid X-Passlatch-CSRF header');
  const mfaOk = ['GET /session', 'POST /auth/logout', 'POST /webauthn/login/options', 'POST /webauthn/login/finish', 'POST /auth/totp'];
  if (s.mfa && !mfaOk.includes(route)) return err(401, 'mfa_required', 'Finish signing in with your passkey.');
  const fresh = () => Date.now() - Date.parse(s.authAt) < 5 * 60_000;
  const admin = () => state.mode === 'multi' && me.role === 'admin';

  switch (route) {
    case 'GET /session':
      return json(200, sessionJSON(me, false));
    case 'POST /auth/logout':
      state.session = null;
      return json(204);
    case 'GET /account/keys':
      return json(200, me.km);
    case 'GET /account':
      return json(200, { user: pub(me), mfaEnabled: methods(me).length > 0, mfaMethods: methods(me), updatedAt: me.createdAt });
    case 'GET /account/audit':
      return json(200, { events: state.audit.filter((e) => e.userId === me.id || e.targetUserId === me.id).slice(0, 100) });
    case 'POST /account/password/start':
      if (!fresh()) return err(401, 'reauth_required', 'Sign in again first.');
      return json(200, opaqueStart(me.email, String(body.registrationRequest), 'password'));
    case 'POST /account/password/finish': {
      const p = state.pending.get(String(body.registrationId));
      if (!p || p.kind !== 'password') return err(400, 'bad_request', 'Unknown registration.');
      me.record = b64ToB64url(String(body.registrationRecord));
      me.km = { ...me.km, kdfParams: body.kdfParams, wrappedVaultKey: body.wrappedVaultKey };
      audit('account.password', me.id);
      return json(204);
    }
    case 'DELETE /account': {
      if (!fresh()) return err(401, 'reauth_required', 'Sign in again first.');
      if (state.mode === 'single') return err(409, 'single_user', 'The only account cannot be deleted.');
      state.users.delete(me.id);
      for (const it of state.items.values()) if (it.ownerId === me.id) state.items.delete(it.id);
      state.session = null;
      return json(204);
    }
    case 'GET /sessions':
      return json(200, { sessions: [{ id: s.id, deviceId: s.deviceId, deviceName: 'This browser (mock)', createdAt: s.createdAt, lastSeenAt: now(), expiresAt: new Date(Date.now() + 3600_000).toISOString(), authenticatedAt: s.authAt, mfaPending: false, ip: '127.0.0.1', userAgent: navigator.userAgent, current: true }] });
    case 'POST /sessions/revoke-others':
      return json(200, { revoked: 0 });
    case 'GET /devices':
      return json(200, { devices: [{ id: s.deviceId, name: 'This browser (mock)', createdAt: s.createdAt, lastSeenAt: now(), current: true }] });
    case 'GET /webauthn/credentials':
      return json(200, { credentials: me.creds.map((c) => ({ id: c.id, name: c.name, transports: ['internal'], createdAt: c.createdAt, prfUnlock: !!c.prfWrappedKey })) });
    case 'POST /webauthn/register/options': {
      const id = uuidv7();
      state.pending.set(id, { kind: 'webauthn-register' });
      const rnd = b64ToB64url(btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))));
      return json(200, {
        ceremonyId: id,
        options: { publicKey: { challenge: rnd, rp: { id: new URL(origin()).hostname, name: 'passlatch' }, user: { id: b64ToB64url(btoa(me.id)), name: me.email, displayName: me.email }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }], authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' }, timeout: 60000, attestation: 'none' } },
      });
    }
    case 'POST /webauthn/register/finish': {
      const cred = body.credential as J;
      me.creds.push({ id: uuidv7(), rawId: String(cred.rawId), name: String(body.name || 'Passkey'), createdAt: now(), prfWrappedKey: body.prfWrappedKey as string | undefined });
      const c = me.creds.at(-1)!;
      return json(201, { id: c.id, name: c.name, createdAt: c.createdAt, prfUnlock: !!c.prfWrappedKey });
    }
    case 'POST /webauthn/login/options': {
      const id = uuidv7();
      const rnd = b64ToB64url(btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))));
      return json(200, { ceremonyId: id, options: { publicKey: { challenge: rnd, rpId: new URL(origin()).hostname, allowCredentials: me.creds.map((c) => ({ type: 'public-key', id: c.rawId })), userVerification: 'preferred', timeout: 60000 } } });
    }
    case 'POST /webauthn/login/finish': {
      const c = me.creds.find((x) => x.rawId === (body.credential as J).rawId);
      if (!c) return err(401, 'mfa_failed', 'That passkey did not work.');
      s.mfa = false;
      s.authAt = now();
      return json(200, { session: sessionJSON(me, true), credentialId: c.id, prfWrappedKey: c.prfWrappedKey });
    }
    case 'POST /auth/totp': {
      const step = me.totp ? totpStep(me.totp.secret, String(body.code ?? '').replace(/\s/g, '')) : -1;
      if (!me.totp || step <= me.totp.lastStep) return err(401, 'mfa_failed', 'that code is not right');
      me.totp.lastStep = step;
      s.mfa = false;
      s.authAt = now();
      return json(200, sessionJSON(me, true));
    }
    case 'POST /account/totp/setup': {
      if (!fresh()) return err(401, 'reauth_required', 'Sign in again first.');
      const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
      const secret = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => alpha[b & 31]).join('');
      const uri = `otpauth://totp/passlatch:${encodeURIComponent(me.email)}?secret=${secret}&issuer=passlatch&algorithm=SHA1&digits=6&period=30`;
      return json(200, { setupToken: secret, secret, uri }); // the mock's token is the secret itself
    }
    case 'PUT /account/totp': {
      if (!fresh()) return err(401, 'reauth_required', 'Sign in again first.');
      const secret = String(body.setupToken ?? '');
      const step = totpStep(secret, String(body.code ?? '').replace(/\s/g, ''));
      if (step < 0) return err(400, 'totp_invalid', 'that code is not right');
      me.totp = { secret, lastStep: step };
      return json(204);
    }
    case 'DELETE /account/totp':
      if (!fresh()) return err(401, 'reauth_required', 'Sign in again first.');
      if (!me.totp) return err(404, 'not_found', 'Not found.');
      delete me.totp;
      return json(204);
    case 'DELETE /webauthn/credentials/:id':
      if (!fresh()) return err(401, 'reauth_required', 'Sign in again first.');
      me.creds = me.creds.filter((c) => c.id !== ids[0]);
      return json(204);

    case 'GET /items': {
      const sinceRaw = query.get('since');
      const since = sinceRaw ? Number(sinceRaw) : null;
      const reset = since !== null && (Number.isNaN(since) || since > state.seq);
      const out = [];
      for (const it of state.items.values()) {
        const a = state.access.get(it.id)?.get(me.id);
        if (!a) continue;
        if (since === null || reset) {
          if (!it.deletedAt) out.push(view(it, me.id));
        } else if (it.seq > since || a.seq > since) out.push(view(it, me.id));
      }
      const removed = since === null || reset ? [] : state.tombstones.filter((t) => t.userId === me.id && t.seq > since).map((t) => t.itemId);
      return json(200, { items: out, removed, cursor: String(state.seq), reset });
    }
  }
  if (method === 'GET' && path.startsWith('/icons/')) return mockIcon(decodeURIComponent(path.slice('/icons/'.length)));
  if (path.startsWith('/items')) return itemRoutes(route, ids, body, me, query);
  if (path.startsWith('/admin')) {
    if (!admin()) return err(state.mode === 'multi' ? 403 : 404, 'forbidden', 'Admins only.');
    // As on the server: changes need a recent sign-in.
    if (!route.startsWith('GET ') && !fresh()) return err(401, 'reauth_required', 'Sign in again first.');
    return adminRoutes(route, ids, body, me);
  }
  if (route === 'POST /users/lookup') {
    if (state.mode !== 'multi') return err(404, 'not_found', 'Not found.');
    const u = userBy(String(body.email).toLowerCase());
    if (!u || u.status !== 'active') return err(404, 'not_found', 'No user with that email.');
    return json(200, { userId: u.id, email: u.email, publicKey: u.km.publicKey });
  }
  return err(404, 'not_found', `No mock for ${route}`);
}

function addItem(me: MUser, b: J) {
  const id = (b.id as string) || uuidv7();
  if (state.items.has(id)) return null;
  const t = now();
  const seq = ++state.seq;
  const it: MItem = { id, ownerId: me.id, version: 1, ciphertext: String(b.ciphertext), nonce: String(b.nonce), size: b64len(String(b.ciphertext)), createdAt: t, updatedAt: t, seq };
  state.items.set(id, it);
  state.access.set(id, new Map([[me.id, { permission: 'owner', wrappedItemKey: String(b.wrappedItemKey), grantedBy: me.id, createdAt: t, seq }]]));
  return it;
}

function itemRoutes(route: string, ids: string[], b: J, me: MUser, query: URLSearchParams): Response {
  const id = ids[0] ?? '';
  const it = live(id);
  const mine = it ? state.access.get(id)?.get(me.id) : undefined;
  switch (route) {
    case 'POST /items': {
      const created = addItem(me, b);
      if (!created) return err(409, 'exists', 'An item with this ID exists.');
      audit('item.create', me.id, { itemId: created.id });
      return json(201, view(created, me.id));
    }
    case 'POST /items/batch': {
      const list = (b.items as J[]) ?? [];
      const out = list.map((x) => addItem(me, x)).filter((x): x is MItem => !!x).map((x) => view(x, me.id));
      return json(201, { items: out });
    }
  }
  if (!it || !mine) return err(404, 'not_found', 'Not found.');
  switch (route) {
    case 'GET /items/:id':
      return json(200, view(it, me.id));
    case 'PUT /items/:id':
      if (mine.permission === 'read') return err(403, 'forbidden', 'Read only.');
      if (b.version !== it.version) return err(409, 'version_conflict', 'The item has changed.', { currentVersion: it.version });
      Object.assign(it, { ciphertext: b.ciphertext, nonce: b.nonce, size: b64len(String(b.ciphertext)), version: it.version + 1, updatedAt: now(), seq: ++state.seq });
      audit('item.update', me.id, { itemId: id });
      return json(200, view(it, me.id));
    case 'DELETE /items/:id': {
      if (mine.permission !== 'owner') return err(403, 'forbidden', 'Only the owner can delete.');
      if (Number(query.get('version')) !== it.version) return err(409, 'version_conflict', 'Changed.', { currentVersion: it.version });
      Object.assign(it, { ciphertext: '', nonce: '', size: 0, version: it.version + 1, deletedAt: now(), updatedAt: now(), seq: ++state.seq });
      audit('item.delete', me.id, { itemId: id });
      return json(204);
    }
    case 'GET /items/:id/access':
      if (mine.permission !== 'owner') return err(403, 'forbidden', 'Owner only.');
      return json(200, { access: [...state.access.get(id)!.entries()].map(([userId, a]) => ({ userId, email: state.users.get(userId)?.email, permission: a.permission, wrappedItemKey: a.wrappedItemKey, grantedBy: a.grantedBy, createdAt: a.createdAt })) });
    case 'POST /items/:id/access': {
      if (mine.permission !== 'owner') return err(403, 'forbidden', 'Owner only.');
      const acc = state.access.get(id)!;
      if (acc.has(String(b.userId))) return err(409, 'exists', 'Already shared with this user.');
      acc.set(String(b.userId), { permission: b.permission as Perm, wrappedItemKey: String(b.wrappedItemKey), grantedBy: me.id, createdAt: now(), seq: ++state.seq });
      audit('item.share', me.id, { itemId: id, targetUserId: b.userId });
      return json(201);
    }
    case 'PATCH /items/:id/access/:id': {
      const a = state.access.get(id)!.get(ids[1]!);
      if (mine.permission !== 'owner' || !a || a.permission === 'owner') return err(403, 'forbidden', 'Owner only.');
      a.permission = b.permission as Perm;
      a.seq = ++state.seq;
      return json(204);
    }
    case 'DELETE /items/:id/access/:id': {
      const target = ids[1]!;
      if (mine.permission !== 'owner' && target !== me.id) return err(403, 'forbidden', 'Owner only.');
      if (target === it.ownerId) return err(400, 'bad_request', 'The owner cannot be removed.');
      state.access.get(id)!.delete(target);
      state.tombstones.push({ userId: target, itemId: id, seq: ++state.seq });
      audit('item.unshare', me.id, { itemId: id, targetUserId: target });
      return json(204);
    }
    case 'POST /items/:id/rotate': {
      if (mine.permission !== 'owner') return err(403, 'forbidden', 'Owner only.');
      if (b.version !== it.version) return err(409, 'version_conflict', 'Changed.', { currentVersion: it.version });
      const seq = ++state.seq;
      const next = new Map<string, MAccess>();
      for (const a of b.access as J[]) next.set(String(a.userId), { permission: a.permission as Perm, wrappedItemKey: String(a.wrappedItemKey), grantedBy: me.id, createdAt: now(), seq });
      for (const uid of state.access.get(id)!.keys()) if (!next.has(uid)) state.tombstones.push({ userId: uid, itemId: id, seq });
      state.access.set(id, next);
      Object.assign(it, { ciphertext: b.ciphertext, nonce: b.nonce, version: it.version + 1, updatedAt: now(), seq });
      audit('item.rotate', me.id, { itemId: id });
      return json(200, view(it, me.id));
    }
  }
  return err(404, 'not_found', 'Not found.');
}

function adminRoutes(route: string, ids: string[], b: J, me: MUser): Response {
  switch (route) {
    case 'GET /admin/users':
      return json(200, { users: [...state.users.values()].map((u) => ({ ...pub(u), mfaEnabled: methods(u).length > 0, mfaMethods: methods(u) })) });
    case 'PATCH /admin/users/:id': {
      const u = state.users.get(ids[0]!);
      if (!u) return err(404, 'not_found', 'Not found.');
      if (u.id === me.id) return err(400, 'bad_request', 'You cannot change your own account here.');
      if (b.status) u.status = b.status as MUser['status'];
      if (b.role) u.role = b.role as MUser['role'];
      return json(200, pub(u));
    }
    case 'DELETE /admin/users/:id':
      if (ids[0] === me.id) return err(400, 'bad_request', 'You cannot delete yourself here.');
      state.users.delete(ids[0]!);
      return json(204);
    case 'POST /admin/users/:id/reset-mfa': {
      const u = state.users.get(ids[0]!);
      if (u) {
        u.creds = [];
        delete u.totp;
      }
      return json(204);
    }
    case 'GET /admin/invites':
      return json(200, { invites: state.invites.map(({ token: _t, ...i }) => i) });
    case 'POST /admin/invites': {
      const token = uuidv7().replace(/-/g, '');
      const inv = { id: uuidv7(), email: String(b.email).toLowerCase(), token, createdBy: me.id, createdAt: now(), expiresAt: new Date(Date.now() + 7 * 86400_000).toISOString() };
      state.invites.push(inv);
      const { token: _t, ...pubInv } = inv;
      return json(201, { invite: pubInv, token });
    }
    case 'DELETE /admin/invites/:id':
      state.invites = state.invites.filter((i) => i.id !== ids[0]);
      return json(204);
    case 'GET /admin/settings':
      return json(200, { signupPolicy: state.signupPolicy });
    case 'PUT /admin/settings':
      state.signupPolicy = b.signupPolicy as typeof state.signupPolicy;
      return json(200, { signupPolicy: state.signupPolicy });
    case 'GET /admin/audit':
      return json(200, { events: state.audit.slice(0, 200) });
  }
  return err(404, 'not_found', 'Not found.');
}

export async function mockFetch(req: Request): Promise<Response> {
  await opaque.ready;
  const url = new URL(req.url);
  const text = req.method === 'GET' || req.method === 'HEAD' ? '' : await req.text();
  const body = text ? (JSON.parse(text) as J) : {};
  await new Promise((r) => setTimeout(r, 40)); // feel like a network
  return handle(req.method, url.pathname.replace(/^\/api\/v1/, ''), url.searchParams, body, req.headers);
}

export async function resetMock(): Promise<void> {
  await opaque.ready;
  state.serverSetup = opaque.server.createSetup();
}

// Synthetic website icons (the mock cannot reach the internet): some with
// their own solid background, some a coloured shape on transparency, so
// both tile looks show up in the demo vault.
const ICON_COLORS = ['#e8453c', '#1f6feb', '#2da44e', '#8250df', '#f2994a', '#0ea5a4', '#d63384', '#24292f'];

async function mockIcon(host: string): Promise<Response> {
  if (typeof OffscreenCanvas === 'undefined') return err(404, 'not_found', 'No icon.');
  let h = 0;
  for (const ch of host) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  if (h % 7 === 0) return err(404, 'not_found', 'No icon.');
  const color = ICON_COLORS[h % ICON_COLORS.length]!;
  const c = new OffscreenCanvas(64, 64);
  const g = c.getContext('2d')!;
  const letter = (host[0] ?? '?').toUpperCase();
  g.font = 'bold 36px system-ui, sans-serif';
  g.textAlign = 'center';
  g.textBaseline = 'middle';
  if (h % 2 === 0) {
    g.fillStyle = color;
    g.fillRect(0, 0, 64, 64);
    g.fillStyle = '#fff';
    g.fillText(letter, 32, 34);
  } else {
    g.fillStyle = color;
    g.beginPath();
    g.arc(32, 32, 26, 0, Math.PI * 2);
    g.fill();
    g.fillStyle = '#fff';
    g.fillText(letter, 32, 34);
  }
  const blob = await c.convertToBlob({ type: 'image/png' });
  return new Response(blob, { status: 200, headers: { 'content-type': 'image/png' } });
}
