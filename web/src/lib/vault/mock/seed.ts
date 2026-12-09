// Seeds the mock backend through the real client code: two accounts, about
// 40 items across folders and tags (weak, expired, TOTP and shared ones
// included), all encrypted by lib/crypto exactly as in production.
import { setBackend } from '../../api/client';
import { createFirstAccount, opaqueLogin, signUp, unlockWithPassword } from '../../app/account';
import { setCsrf } from '../../api/client';
import { setMeta, storeWithDeviceKey } from '../../crypto/device';
import { keys } from '../../crypto/session';
import { vault } from '../store.svelte';
import { newItemData, uuidv7, type Folder, type ItemData } from '../types';
import { mockFetch, origin, resetMock, state } from './server';

export const DEMO = { email: 'demo@passlatch.dev', password: 'correct horse battery staple', name: 'Demo User' };
export const FRIEND = { email: 'sam@passlatch.dev', password: 'sam-has-a-long-passphrase' };
const FAST_KDF = { memory: 19456, iterations: 2 };

const days = (n: number) => new Date(Date.now() + n * 86400_000).toISOString().slice(0, 10);

function folders(): Folder[] {
  const f = (name: string, parentId: string | null = null): Folder => ({ id: uuidv7(), name, parentId });
  const personal = f('Personal');
  const finance = f('Finance');
  const eng = f('Engineering');
  const prod = f('Production', eng.id);
  const staging = f('Staging', eng.id);
  const family = f('Family');
  const travel = f('Travel', personal.id);
  return [personal, travel, finance, eng, prod, staging, family];
}

function items(fs: Folder[]): ItemData[] {
  const id = (name: string) => fs.find((x) => x.name === name)!.id;
  const L = (name: string, url: string, username: string, password: string, folder: string | null, tags: string[], extra: Partial<ItemData> = {}) =>
    newItemData({ name, url, username, password, folderId: folder ? id(folder) : null, tags, ...extra });
  return [
    L('GitHub', 'https://github.com', 'demo-dev', 'gH7$kQ2!vLm9#xPw4zR8', 'Engineering', ['dev', '2fa'], { totp: 'JBSWY3DPEHPK3PXP', notes: 'Recovery codes are in the safe.' }),
    L('AWS Console', 'https://console.aws.amazon.com', 'admin@acme.example', 'Aw5!prod-Qz8#mK2$vB7n', 'Production', ['dev', 'work', '2fa'], { totp: 'otpauth://totp/AWS:admin?secret=KRSXG5CTMVRXEZLU&issuer=AWS' }),
    L('Production database', 'https://db.acme.example', 'postgres', 'Pg!9xL2#qR7$mW4vZ8kT', 'Production', ['dev', 'work'], { notes: 'Read replica: db-ro.acme.example' }),
    L('Grafana', 'https://grafana.acme.example', 'demo', 'graf4na-Monit0r!ng-22', 'Production', ['dev', 'work']),
    L('Staging admin', 'https://staging.acme.example/admin', 'admin', 'password123', 'Staging', ['dev', 'work'], { notes: 'Change before launch.' }),
    L('Staging database', 'https://db.staging.acme.example', 'postgres', 'staging', 'Staging', ['dev']),
    L('Sentry', 'https://sentry.io', 'demo@acme.example', 'S3ntry!err0rs#Tr4ck', 'Engineering', ['dev', 'work']),
    L('Docker Hub', 'https://hub.docker.com', 'demodev', 'D0cker-Wh4le-Sw1m!', 'Engineering', ['dev']),
    L('npm', 'https://www.npmjs.com', 'demodev', 'npm!Publ1sh-Th1ngs#9', 'Engineering', ['dev', '2fa'], { totp: 'GEZDGNBVGY3TQOJQ' }),
    L('Cloudflare', 'https://dash.cloudflare.com', 'demo@acme.example', 'CfL4re!Edge#Netw0rk', 'Production', ['dev', 'work'], { expires: days(-12) }),
    L('Bank of Example', 'https://bank.example.com', 'demo.user', 'B4nk!ng-S4fe#Vault99', 'Finance', ['finance', '2fa'], { expires: days(45) }),
    L('Credit card', 'https://card.example.com', '4111 1111 1111 1111', '0427', 'Finance', ['finance'], { notes: 'Expires 09/28. CVV on the back.', fields: [{ label: 'CVV', value: '123', secret: true }] }),
    L('Tax portal', 'https://tax.example.gov', 'demo-123456', 'summer2024', 'Finance', ['finance'], { expires: days(-3) }),
    L('Brokerage', 'https://broker.example.com', 'demo.user', 'St0cks&Bonds!Gr0w-77', 'Finance', ['finance', '2fa']),
    L('PayPal', 'https://www.paypal.com', 'demo@passlatch.dev', 'P4yP4l-Tr4nsf3r!z', 'Finance', ['finance']),
    L('Gmail', 'https://mail.google.com', 'demo@passlatch.dev', 'M4il!Inb0x#Zer0-Hero', 'Personal', ['personal', '2fa'], { totp: 'MFRGGZDFMZTWQ2LK' }),
    L('Apple ID', 'https://appleid.apple.com', 'demo@passlatch.dev', 'Appl3!Orch4rd#Fr3sh', 'Personal', ['personal', '2fa']),
    L('Netflix', 'https://www.netflix.com', 'demo@passlatch.dev', 'netflix1', 'Personal', ['streaming', 'personal']),
    L('Spotify', 'https://www.spotify.com', 'demo@passlatch.dev', 'Sp0tify-Mus1c!Lo0p', 'Personal', ['streaming', 'personal']),
    L('YouTube Premium', 'https://youtube.com', 'demo@passlatch.dev', 'qwerty123', 'Personal', ['streaming']),
    L('Twitter / X', 'https://x.com', '@demo', 'Tw33t!Th1s#Bird-42', 'Personal', ['social']),
    L('LinkedIn', 'https://www.linkedin.com', 'demo@passlatch.dev', 'L1nked!Netw0rk#Pro', 'Personal', ['social', 'work']),
    L('Mastodon', 'https://mastodon.social', 'demo', 'T00ts-And-Bo0sts!', 'Personal', ['social']),
    L('Airline miles', 'https://air.example.com', 'FF12345678', 'Fly1ng!H1gh#Mil3s', 'Travel', ['travel'], { expires: days(-40) }),
    L('Hotel rewards', 'https://hotel.example.com', 'demo.user', 'Sl33p!W3ll#Rest', 'Travel', ['travel']),
    L('Passport number', '', '', 'X12345678', 'Travel', ['travel'], { notes: 'Renew before 2031.', expires: days(900) }),
    L('Rail pass', 'https://rail.example.com', 'demo', 'letmein', 'Travel', ['travel']),
    L('Home router', 'http://192.168.1.1', 'admin', 'R0uter!H0me#Mesh-5G', 'Family', ['home']),
    L('School portal', 'https://school.example.edu', 'parent.demo', 'Sch00l!Rep0rt#Card', 'Family', ['family']),
    L('Pediatrician', 'https://clinic.example.com', 'demo.family', 'D0ct0r!Vis1t#Kids', 'Family', ['family', 'health']),
    L('Electricity', 'https://power.example.com', 'acct-998877', 'W4tts!And-Volts#99', 'Family', ['home', 'finance']),
    L('Slack', 'https://acme.slack.com', 'demo@acme.example', 'Sl4ck!Ch4nnels#Busy', null, ['work']),
    L('Notion', 'https://www.notion.so', 'demo@acme.example', 'N0tes!Ev3rywhere#Do', null, ['work']),
    L('Figma', 'https://www.figma.com', 'demo@acme.example', 'F1gma!Fr4mes#Pixel', null, ['work', 'design']),
    L('Zoom', 'https://zoom.us', 'demo@acme.example', 'zoom2020', null, ['work']),
    L('Wi-Fi guest network', '', 'Guest', 'welcome-friends-2025', null, ['home'], { notes: 'SSID: Example-Guest' }),
    L('Old forum account', 'https://forum.example.org', 'demo1999', '123456', null, ['social'], { expires: days(-200) }),
  ];
}

const shared = (): ItemData[] => [
  newItemData({ name: 'Family Netflix', url: 'https://www.netflix.com', username: 'family@passlatch.dev', password: 'F4mily!M0vie#N1ght', tags: ['streaming', 'family'], ownerEmail: FRIEND.email }),
  newItemData({ name: 'Home Wi-Fi', username: 'Example-5G', password: 'b4ckyard-sw1ng-p4tio', tags: ['home'], notes: 'Router is in the hallway closet.', ownerEmail: FRIEND.email }),
  newItemData({ name: 'Water utility', url: 'https://water.example.com', username: 'acct-55443', password: 'Dr1p!Dr0p#Fl0w', tags: ['home', 'finance'], ownerEmail: FRIEND.email }),
];

async function signInAs(email: string, password: string, secretKey: Uint8Array) {
  const s = await opaqueLogin(email, password);
  setCsrf(s.csrfToken);
  await unlockWithPassword(s.keys!, password, secretKey);
  await vault.open(s.user.id!, email, { offlineCache: false });
  return s;
}

async function signOutSeed() {
  keys.lock();
  vault.clear();
  state.session = null;
  setCsrf(null);
}

export async function installMock(): Promise<void> {
  await resetMock();
  setBackend(mockFetch);
  state.setupDone = false;
  state.users.clear();
  state.items.clear();
  state.access.clear();
  const demo = await createFirstAccount(DEMO.email, DEMO.password, { setupToken: 'mock', mode: 'multi', publicUrl: origin(), signupPolicy: 'open' }, FAST_KDF);
  const friend = await signUp(FRIEND.email, FRIEND.password, undefined, FAST_KDF);
  state.signupPolicy = 'invite';

  await signInAs(FRIEND.email, FRIEND.password, friend.secretKey);
  for (const d of shared()) {
    const id = await vault.create(d);
    await vault.share(vault.get(id)!, DEMO.email, d.name === 'Home Wi-Fi' ? 'read' : 'edit');
  }
  await signOutSeed();

  await signInAs(DEMO.email, DEMO.password, demo.secretKey);
  const fs = folders();
  await vault.saveMeta({ v: 1, kind: 'meta', displayName: DEMO.name, folders: fs, favorites: [] });
  await vault.createMany(items(fs));
  const favs = vault.items.filter((i) => ['GitHub', 'Gmail', 'Bank of Example', 'AWS Console'].includes(i.data.name)).map((i) => i.id);
  await vault.saveMeta({ ...vault.meta, favorites: favs });
  // One item with a share the demo user owns.
  const gh = vault.items.find((i) => i.data.name === 'Slack');
  if (gh) await vault.share(gh, FRIEND.email, 'read');
  // The friend's shares, accepted, as they would be after a first look.
  await vault.checkShares();
  for (const it of vault.items.filter((i) => i.permission !== 'owner')) await vault.accept(vault.get(it.id)!);
  await signOutSeed();

  // Pretend this device signed in before: the Secret Key is stored and the email remembered.
  await storeWithDeviceKey(DEMO.email, demo.secretKey);
  await setMeta('email', DEMO.email);
}
