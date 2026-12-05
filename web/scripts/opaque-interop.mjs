// Proves @serenity-kit/opaque interoperates with the passlatch server
// (bytemare/opaque): setup + registration, then login, then a wrong
// password. Usage: node scripts/opaque-interop.mjs http://localhost:18090 <setup-token>
import * as opaque from '@serenity-kit/opaque';

const [base, token] = process.argv.slice(2);
const b64u2b64 = (s) => Buffer.from(s, 'base64url').toString('base64');
const b642b64u = (s) => Buffer.from(s, 'base64').toString('base64url');
async function post(path, body, headers = {}) {
  const r = await fetch(base + '/api/v1' + path, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null, headers: r.headers };
}
await opaque.ready;
const email = 'interop@example.com';
const password = 'correct horse battery staple';
const ids = { client: email };
const ks = 'memory-constrained';

const { clientRegistrationState, registrationRequest } = opaque.client.startRegistration({ password });
const s1 = await post('/setup/start', { setupToken: token, email, registrationRequest: b64u2b64(registrationRequest) });
if (s1.status !== 200) throw new Error('setup/start ' + s1.status + JSON.stringify(s1.body));
const reg = opaque.client.finishRegistration({ password, clientRegistrationState, registrationResponse: b642b64u(s1.body.registrationResponse), identifiers: ids, keyStretching: ks });
const rand = (n) => Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('base64');
const s2 = await post('/setup', {
  setupToken: token, registrationId: s1.body.registrationId, registrationRecord: b64u2b64(reg.registrationRecord),
  mode: 'single',
  kdfParams: { algorithm: 'argon2id', memory: 65536, iterations: 3, parallelism: 1, salt: rand(16) },
  wrappedVaultKey: rand(72), publicKey: rand(64), wrappedPrivateKey: rand(120),
});
if (s2.status !== 201) throw new Error('setup ' + s2.status + JSON.stringify(s2.body));
console.log('registration ok');

async function login(pw) {
  const { clientLoginState, startLoginRequest } = opaque.client.startLogin({ password: pw });
  const l1 = await post('/auth/login/start', { email, ke1: b64u2b64(startLoginRequest) });
  if (l1.status !== 200) throw new Error('login/start ' + l1.status);
  const fin = opaque.client.finishLogin({ clientLoginState, loginResponse: b642b64u(l1.body.ke2), password: pw, identifiers: ids, keyStretching: ks });
  if (!fin) return { client: 'rejected' };
  const l2 = await post('/auth/login/finish', { loginId: l1.body.loginId, ke3: b64u2b64(fin.finishLoginRequest) });
  return { client: 'ok', server: l2.status, exportKey: fin.exportKey, serverKey: fin.serverStaticPublicKey };
}
const good = await login(password);
console.log('good password:', good.client, good.server, 'export key matches registration:', good.exportKey === reg.exportKey);
const info = await (await fetch(base + '/api/v1/server-info')).json();
console.log('server public key matches server-info:', b64u2b64(good.serverKey) === info.opaque.serverPublicKey);
console.log('wrong password:', (await login('wrong password')).client);
