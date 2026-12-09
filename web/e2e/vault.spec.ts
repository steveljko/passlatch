// The whole product against the real server: setup, account creation,
// items, sign-out and sign-in, locking and (multi-user) sharing. Every page
// must run under the server's strict CSP with Trusted Types, and no
// plaintext may reach the network or IndexedDB.
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { createHmac } from 'node:crypto';

const MODE = (process.env.E2E_MODE ?? 'multi') as 'single' | 'multi';
const OWNER = { email: 'owner@example.test', password: 'purple elephant juggling quietly 42' };
const FRIEND = { email: 'friend@example.test', password: 'orange giraffe whistling softly 17' };
// Distinctive strings that must only ever exist decrypted in memory.
const MARKER_NAME = 'Plaintext Marker Bank';
const MARKER_SECRET = 'zebra-MARKER-7f3c9a-secret';
const MARKERS = [MARKER_NAME, MARKER_SECRET, 'marker-user'];

test.describe.configure({ mode: 'serial' });

interface Watched {
  page: Page;
  errors: string[];
  leaks: string[];
}

async function open(browser: Browser): Promise<{ ctx: BrowserContext; w: Watched }> {
  const ctx = await browser.newContext({ acceptDownloads: true });
  const page = await ctx.newPage();
  const w: Watched = { page, errors: [], leaks: [] };
  page.on('console', (m) => {
    // The browser logs expected 4xx answers (e.g. the signed-out session check).
    if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) w.errors.push(m.text());
  });
  page.on('pageerror', (e) => w.errors.push(e.message));
  page.on('request', (r) => {
    const body = r.postData() ?? '';
    const url = r.url();
    for (const m of MARKERS) {
      const b64 = Buffer.from(m).toString('base64');
      if (body.includes(m) || body.includes(b64) || url.includes(encodeURIComponent(m))) w.leaks.push(`${r.method()} ${url}`);
    }
  });
  return { ctx, w };
}

async function storedPlaintext(page: Page): Promise<string[]> {
  return page.evaluate(async (markers) => {
    const hits: string[] = [];
    const dec = new TextDecoder('latin1');
    const text = (v: unknown) => JSON.stringify(v, (_k, x) => (ArrayBuffer.isView(x) ? dec.decode(x as Uint8Array) : x instanceof ArrayBuffer ? dec.decode(new Uint8Array(x)) : x));
    for (const { name } of await indexedDB.databases()) {
      if (!name) continue;
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const q = indexedDB.open(name);
        q.onsuccess = () => res(q.result);
        q.onerror = () => rej(q.error);
      });
      for (const s of Array.from(db.objectStoreNames)) {
        const all = await new Promise<unknown[]>((res) => {
          const q = db.transaction(s).objectStore(s).getAll();
          q.onsuccess = () => res(q.result);
        });
        const t = text(all);
        if (markers.some((m) => t.includes(m))) hits.push(`${name}/${s}`);
      }
      db.close();
    }
    const ls = JSON.stringify(localStorage) + JSON.stringify(sessionStorage);
    if (markers.some((m) => ls.includes(m))) hits.push('web storage');
    return hits;
  }, MARKERS);
}

// FRONTEND.md specifies the accent (#ff6a1a) for white button labels and
// for the wordmark on the shell colour; both fall below WCAG AA. Those
// specified pairings are exempt so every other contrast problem still
// fails the run.
const isSpecifiedAccent = (summary = '') => /ff6a1a/i.test(summary);

async function axe(page: Page, what: string) {
  await page.mouse.move(0, 0); // no hover states
  await page.evaluate(() => Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined)))); // no half-finished transitions
  const r = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze();
  const bad = r.violations
    .filter((v) => v.impact === 'critical' || v.impact === 'serious')
    .map((v) => ({ ...v, nodes: v.id === 'color-contrast' ? v.nodes.filter((n) => !isSpecifiedAccent(n.failureSummary)) : v.nodes }))
    .filter((v) => v.nodes.length > 0);
  const report = bad.flatMap((v) => v.nodes.map((n) => `${what}: ${v.id} ${n.target.join(' ')} ${n.failureSummary?.split('\n').slice(1).join(' ') ?? ''}`));
  expect(report).toEqual([]);
}

async function createAccount(page: Page, who: { email: string; password: string }, emailPrefilled = false): Promise<string> {
  if (!emailPrefilled) await page.locator('#ca-email').fill(who.email);
  await page.locator('#ca-pw').fill(who.password);
  await page.locator('#ca-pw2').fill(who.password);
  await page.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByText('Download Emergency Kit')).toBeVisible({ timeout: 60_000 });
  const key = (await page.locator('body').innerText()).match(/A3(?:-[0-9A-Z]{6}){5}/)?.[0];
  expect(key).toBeTruthy();
  const [kit] = await Promise.all([page.waitForEvent('download'), page.getByText('Download Emergency Kit').click()]);
  expect(kit.suggestedFilename()).toMatch(/\.pdf$/);
  const chars = key!.slice(3).replace(/-/g, '');
  for (const input of await page.getByLabel(/Character \d+ of the Secret Key/).all()) {
    const n = Number((await input.getAttribute('aria-label'))!.match(/\d+/)![0]);
    await input.fill(chars[n - 1]!);
  }
  await page.getByRole('button', { name: 'Continue to your vault' }).click();
  return key!;
}

async function signOut(page: Page) {
  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Sign out/ }).click();
  await expect(page.locator('input[type=password]')).toBeVisible({ timeout: 20_000 });
}

let owner: Watched;
let ownerSecretKey = '';
let friendSecretKey = '';
let ownerCtx: BrowserContext;

test.afterAll(async () => {
  await ownerCtx?.close();
});

test('first-run setup creates the owner account', async ({ browser }) => {
  ({ ctx: ownerCtx, w: owner } = await open(browser));
  const page = owner.page;
  await page.goto('/');
  await axe(page, 'setup');
  const throughWizard = async (token: string) => {
    await page.locator('#token').fill(token);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('radio').nth(MODE === 'single' ? 0 : 1).click();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('button', { name: 'Continue' }).click();
  };

  // A wrong token comes back to step 1 with the reason shown.
  await throughWizard('e2e-setup-token-WRONG-0123456789');
  await page.locator('#ca-email').fill(OWNER.email);
  await page.locator('#ca-pw').fill(OWNER.password);
  await page.locator('#ca-pw2').fill(OWNER.password);
  await page.getByRole('button', { name: 'Create account' }).click();
  await expect(page.getByRole('alert')).toHaveText(/setup token was not accepted/, { timeout: 30_000 });
  await expect(page.locator('.toast')).toHaveText(/setup token was not accepted/);
  await expect(page.locator('#token')).toHaveAttribute('aria-invalid', 'true');

  await throughWizard('e2e-setup-token-0123456789abcdef');
  ownerSecretKey = await createAccount(page, OWNER);
  await expect(page.getByText(/vault is empty/i)).toBeVisible({ timeout: 60_000 });
  await axe(page, 'empty vault');
});

test('items are encrypted before they leave the browser', async () => {
  const page = owner.page;
  await page.locator('button.new').click();
  await page.locator('#ed-name').fill(MARKER_NAME);
  await page.locator('#ed-user').fill('marker-user');
  await page.locator('#ed-pw').fill(MARKER_SECRET);
  await page.locator('#ed-url').fill('https://bank.example');
  await page.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(page.getByRole('heading', { name: MARKER_NAME })).toBeVisible();
  await axe(page, 'vault with details');

  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.locator('#ed-notes').fill('edited once');
  await page.getByRole('button', { name: 'Save changes' }).click();
  await expect(page.getByText('edited once')).toBeVisible();

  expect(owner.leaks).toEqual([]);
  expect(await storedPlaintext(page)).toEqual([]);
});

test('signing out and back in decrypts the vault again', async () => {
  const page = owner.page;
  await signOut(page);
  await axe(page, 'sign in');
  await page.locator('input[type=password]').fill(OWNER.password);
  await page.locator('input[type=password]').press('Enter');
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
});

async function newDeviceSignIn(browser: Browser, email: string, password: string) {
  const { ctx, w } = await open(browser);
  const page = w.page;
  await page.goto('/');
  await page.locator('#email').fill(email);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.locator('#secret-key').fill(ownerSecretKey);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.locator('#password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  return { ctx, w };
}

test('a new device needs the Secret Key; wrong logins look the same', async ({ browser }) => {
  const wrong = await newDeviceSignIn(browser, OWNER.email, 'definitely not it');
  const wrongMsg = wrong.w.page.getByRole('alert');
  await expect(wrongMsg).toBeVisible({ timeout: 30_000 });
  const unknown = await newDeviceSignIn(browser, 'nobody@example.test', 'definitely not it');
  await expect(unknown.w.page.getByRole('alert')).toHaveText((await wrongMsg.innerText()).trim(), { timeout: 30_000 });
  await wrong.ctx.close();
  await unknown.ctx.close();

  const ok = await newDeviceSignIn(browser, OWNER.email, OWNER.password);
  await expect(ok.w.page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
  expect(ok.w.errors).toEqual([]);
  expect(await storedPlaintext(ok.w.page)).toEqual([]);
  await ok.ctx.close();
});

test('locking wipes the keys; unlocking needs only the password', async () => {
  const page = owner.page;
  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Lock/ }).click();
  await expect(page.getByRole('heading', { name: 'Unlock' })).toBeVisible();
  await expect(page.getByText(MARKER_NAME)).toHaveCount(0);
  await axe(page, 'unlock');
  await page.locator('input[type=password]').fill('not the password');
  await page.locator('input[type=password]').press('Enter');
  await expect(page.getByRole('alert')).toBeVisible({ timeout: 30_000 });
  await page.locator('input[type=password]').fill(OWNER.password);
  await page.locator('input[type=password]').press('Enter');
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
});

test('sharing with an invited user', async ({ browser }) => {
  test.skip(MODE !== 'multi', 'multi-user only');
  const page = owner.page;
  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Settings/ }).click();
  await page.getByText('Admin', { exact: true }).first().click();
  await axe(page, 'admin');
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await page.locator('#inv').fill(FRIEND.email);
  await page.getByRole('button', { name: 'Create invite' }).click();
  const link = (await page.locator('.link-box').innerText()).trim();
  expect(link).toContain('invite=');
  await page.keyboard.press('Escape');
  await page.getByText('Back to vault').click();

  const { ctx, w: friend } = await open(browser);
  await friend.page.goto(link.replace(/^https?:\/\/[^/]+/, ''));
  friendSecretKey = await createAccount(friend.page, FRIEND, true);
  await expect(friend.page.getByText(/vault is empty/i)).toBeVisible({ timeout: 60_000 });

  await page.getByText(MARKER_NAME).first().click();
  await page.getByRole('button', { name: 'Share', exact: true }).click();
  await page.locator('#share-email').fill(FRIEND.email);
  await page.getByRole('dialog').getByRole('button', { name: 'Next' }).click();
  await expect(page.getByText('Not verified yet')).toBeVisible();
  await axe(page, 'share with safety number');
  const ownerSees = await safetyNumberOn(page);

  // The friend sees the same number from their side.
  await friend.page.getByRole('button', { name: /^Account:/ }).click();
  await friend.page.getByRole('menuitem', { name: /Settings/ }).click();
  await friend.page.getByText('People', { exact: true }).first().click();
  await friend.page.getByLabel('Their email').fill(OWNER.email);
  await friend.page.getByRole('button', { name: 'Show number' }).click();
  expect(await safetyNumberOn(friend.page)).toBe(ownerSees);
  await friend.page.getByRole('button', { name: /mark as verified/ }).click();
  await expect(friend.page.getByText('Verified. This is the key')).toBeVisible();
  await friend.page.getByText('Back to vault').click();

  await page.getByRole('button', { name: /mark as verified/ }).click();
  await expect(page.getByText('Verified. This is the key')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Share', exact: true }).click();
  await expect(page.getByText(FRIEND.email, { exact: true })).toBeVisible();

  await friend.page.reload();
  await friend.page.locator('input[type=password]').fill(FRIEND.password);
  await friend.page.locator('input[type=password]').press('Enter');
  await expect(friend.page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
  await friend.page.getByText(MARKER_NAME).first().click();
  await friend.page.getByRole('button', { name: 'Reveal password' }).click();
  await expect(friend.page.getByText(MARKER_SECRET)).toBeVisible();
  // Signed by the owner, whose key the friend verified; waits to be accepted.
  await expect(friend.page.getByText(`${OWNER.email} shared this with you`)).toBeVisible();
  await expect(friend.page.getByText('You have not compared')).toHaveCount(0);
  await friend.page.getByRole('button', { name: 'Accept', exact: true }).click();
  await expect(friend.page.getByText('Added to your vault')).toBeVisible();
  await expect(friend.page.getByRole('button', { name: 'Accept', exact: true })).toHaveCount(0);

  expect(friend.leaks).toEqual([]);
  expect(await storedPlaintext(friend.page)).toEqual([]);
  expect(friend.errors).toEqual([]);
  await ctx.close();
});

async function safetyNumberOn(page: Page): Promise<string> {
  const label = await page.getByLabel(/^Safety number /).getAttribute('aria-label');
  expect(label).toMatch(/^Safety number (\d{5} ){7}\d{5}$/);
  return label!;
}

test('a changed key blocks sharing until it is verified again', async ({ browser }) => {
  test.skip(MODE !== 'multi', 'multi-user only');
  const page = owner.page;
  // The friend deletes their account and signs up again: a new key pair,
  // exactly what a server swapping keys would look like.
  const { ctx, w: friend } = await open(browser);
  await friend.page.goto('/');
  await friend.page.locator('#email').fill(FRIEND.email);
  await friend.page.getByRole('button', { name: 'Continue' }).click();
  await friend.page.locator('#secret-key').fill(friendSecretKey);
  await friend.page.getByRole('button', { name: 'Continue' }).click();
  await friend.page.locator('#password').fill(FRIEND.password);
  await friend.page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(friend.page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
  await friend.page.getByRole('button', { name: /^Account:/ }).click();
  await friend.page.getByRole('menuitem', { name: /Settings/ }).click();
  await friend.page.getByRole('button', { name: 'Delete account' }).click();
  await friend.page.locator('#dpw').fill(FRIEND.password);
  await friend.page.locator('#dc').fill('delete');
  await friend.page.getByRole('dialog').getByRole('button', { name: 'Delete account' }).click();
  await expect(friend.page.locator('input[type=email], input[type=password]').first()).toBeVisible({ timeout: 30_000 });

  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Settings/ }).click();
  await page.getByText('Admin', { exact: true }).first().click();
  await page.getByRole('button', { name: 'Invite', exact: true }).click();
  await page.locator('#inv').fill(FRIEND.email);
  await page.getByRole('button', { name: 'Create invite' }).click();
  const link = (await page.locator('.link-box').innerText()).trim();
  await page.keyboard.press('Escape');
  await page.getByText('Back to vault').click();
  await friend.page.goto(link.replace(/^https?:\/\/[^/]+/, ''));
  await createAccount(friend.page, FRIEND, true);
  await expect(friend.page.getByText(/vault is empty/i)).toBeVisible({ timeout: 60_000 });

  await page.getByText(MARKER_NAME).first().click();
  await page.getByRole('button', { name: 'Share', exact: true }).click();
  await page.locator('#share-email').fill(FRIEND.email);
  await page.getByRole('dialog').getByRole('button', { name: 'Next' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Their key has changed' })).toBeVisible();
  await expect(page.getByRole('dialog').getByRole('button', { name: /Share/ })).toBeDisabled();
  await axe(page, 'changed key warning');
  await page.getByRole('button', { name: /I compared the new number/ }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Share', exact: true }).click();
  await expect(page.getByText(FRIEND.email, { exact: true })).toBeVisible();

  // Removing them rotates the item key.
  await page.getByRole('button', { name: `Remove ${FRIEND.email} and rotate the key` }).click();
  await expect(page.getByText('key rotated').first()).toBeVisible();
  expect(friend.errors).toEqual([]);
  await ctx.close();
});

/** RFC 6238 code for a base32 secret, `offset` steps from now. */
function totpCode(secret: string, offset = 0): string {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret) bits += alpha.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const mac = createHmac('sha1', key).update(msg).digest();
  const off = mac[mac.length - 1]! & 0x0f;
  return String((mac.readUInt32BE(off) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

async function openSecurity(page: Page) {
  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Settings/ }).click();
  await page.getByText('Security', { exact: true }).first().click();
}

test('an authenticator app becomes a second sign-in step', async () => {
  const page = owner.page;
  await openSecurity(page);
  await page.getByRole('button', { name: 'Set up' }).click();
  await page.getByRole('dialog').getByLabel('Master password').fill(OWNER.password);
  await page.getByRole('dialog').getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
  await axe(page, 'authenticator setup');
  const secret = (await page.getByLabel('Setup key', { exact: true }).innerText()).replace(/\s/g, '');
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  await page.locator('#totp-code').fill('000000' === totpCode(secret) ? '111111' : '000000');
  await page.getByRole('button', { name: 'Turn on' }).click();
  await expect(page.locator('#totp-error')).toContainText('isn’t right');
  await page.locator('#totp-code').fill(totpCode(secret));
  await page.getByRole('button', { name: 'Turn on' }).click();
  await expect(page.getByText('Authenticator app turned on').first()).toBeVisible();
  await expect(page.getByRole('button', { name: 'Remove' })).toBeVisible();
  await page.getByText('Back to vault').click();

  // Signing in now asks for a code after the master password.
  await signOut(page);
  await page.locator('input[type=password]').fill(OWNER.password);
  await page.locator('input[type=password]').press('Enter');
  await expect(page.getByLabel('Authentication code')).toBeVisible({ timeout: 60_000 });
  await axe(page, 'sign in with an authenticator code');
  await page.getByLabel('Authentication code').fill('12345');
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByRole('alert')).toContainText('six-digit');
  // The setup code is used up; the next one works.
  const next = totpCode(secret, 1);
  await page.getByLabel('Authentication code').fill(`${next.slice(0, 3)} ${next.slice(3)}`);
  await page.getByRole('button', { name: 'Verify' }).click();
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });

  // Remove it again; sign-in goes back to the master password alone.
  await openSecurity(page);
  await page.getByRole('button', { name: 'Remove' }).click();
  await page.getByRole('dialog').getByLabel('Master password').fill(OWNER.password);
  await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Authenticator app removed').first()).toBeVisible();
  await expect(page.getByRole('button', { name: 'Set up' })).toBeVisible();
  await page.getByText('Back to vault').click();
});

test('a passkey alone signs in and unlocks the vault', async () => {
  const page = owner.page;
  // A platform authenticator with Touch ID-style verification and PRF.
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true },
  });

  await openSecurity(page);
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await page.getByRole('dialog').getByRole('textbox').first().fill('Touch ID');
  await axe(page, 'add a passkey');
  await page.getByRole('dialog').getByLabel('Master password').fill('not the password');
  await page.getByRole('dialog').getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('wrong', { timeout: 30_000 });
  await page.getByRole('dialog').getByLabel('Master password').fill(OWNER.password);
  await page.getByRole('dialog').getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText('Passkey added').first()).toBeVisible({ timeout: 30_000 });
  await page.getByText('Back to vault').click();

  // Either one is enough: the master password does not ask for the passkey.
  const passkeyCalls: string[] = [];
  const watch = (r: { url(): string }) => r.url().includes('/webauthn/login/') && passkeyCalls.push(r.url());
  page.on('request', watch);
  await signOut(page);
  await page.locator('#password').fill(OWNER.password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
  page.off('request', watch);
  expect(passkeyCalls).toEqual([]);

  // Or the passkey alone, as on a new device: sign out and forget everything
  // this browser kept, Secret Key included.
  await signOut(page);
  await page.evaluate(async () => {
    for (const { name } of await indexedDB.databases()) if (name) indexedDB.deleteDatabase(name);
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.reload();
  await expect(page.locator('#email')).toBeVisible({ timeout: 20_000 });
  await axe(page, 'sign in with a passkey');
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });

  // Locked, it offers the passkey or the master password.
  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Lock/ }).click();
  const biometric = page.getByRole('button', { name: /^Unlock with (Touch ID|Windows Hello|Passkey)$/ });
  await expect(biometric).toBeVisible();
  await expect(page.getByLabel('Master password')).toBeVisible();
  await page.screenshot({ path: process.env.SHOT_DIR ? `${process.env.SHOT_DIR}/unlock-choose.png` : undefined });
  await axe(page, 'unlock with a passkey');
  await biometric.click();
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });

  await page.getByRole('button', { name: /^Account:/ }).click();
  await page.getByRole('menuitem', { name: /Lock/ }).click();
  await expect(biometric).toBeVisible();
  await page.screenshot({ path: process.env.SHOT_DIR ? `${process.env.SHOT_DIR}/unlock-password.png` : undefined });
  await page.locator('input[type=password]').fill(OWNER.password);
  await page.locator('input[type=password]').press('Enter');
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });

  // Removed, the passkey is turned away.
  await openSecurity(page);
  await page.getByRole('button', { name: /^Remove Touch ID/ }).click();
  await page.getByRole('dialog').getByLabel('Master password').fill(OWNER.password);
  await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click();
  await expect(page.getByText('Passkey removed').first()).toBeVisible();
  await page.getByText('Back to vault').click();
  await signOut(page);
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  await expect(page.getByRole('alert')).toContainText('isn’t registered', { timeout: 30_000 });
  await page.locator('#password').fill(OWNER.password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByText(MARKER_NAME).first()).toBeVisible({ timeout: 60_000 });
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId });
  await cdp.detach();
});

test('no CSP, Trusted Types or script errors anywhere', async () => {
  expect(owner.leaks).toEqual([]);
  expect(owner.errors).toEqual([]);
});
