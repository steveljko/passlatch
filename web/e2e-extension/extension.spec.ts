// The extension in a real Chrome against the real server: connect, sign in
// with the Secret Key, copy a password and have it cleared, survive the
// popup closing, lock and unlock, and sign in with an authenticator code.
//
// Branded Chrome ignores --load-extension, so the extension is installed
// over the DevTools pipe (Extensions.loadUnpacked) and the pages are driven
// over a second, port-based DevTools connection that sees that profile.
import { expect, test, chromium, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const port = process.env.E2E_PORT ?? '18310';
const SERVER = `http://127.0.0.1:${port}`;
const OWNER = { email: 'owner@example.test', password: 'purple elephant juggling quietly 42' };
const SITE_PORT = Number(port) + 89;
const SITE = `http://127.0.0.1:${SITE_PORT}`;
const LOGIN = { name: 'Local Login', user: 'fill-user', password: 'Fill-p4ss-9b2d', url: `${SITE}/login` };
// A login page with traps: a search box outside the form, a hidden password
// field before the real one, and a listener like a framework's.
const LOGIN_HTML = `<!doctype html><title>Login</title>
<input name="q" type="text" placeholder="Search the site">
<form><input type="password" name="trap" style="display:none">
<input type="text" name="username" autocomplete="username"><input type="password" name="password">
<button>Sign in</button></form>
<script>window.seen = 0; document.addEventListener('input', () => window.seen++);</script>`;
const STEP_HTML = `<!doctype html><title>Step 1</title>
<input name="q" type="text" placeholder="Search"><form><input type="email" name="identifier"><button>Next</button></form>`;
// For the save offer: a sign-up form, and the page it leads to.
const SIGNUP_HTML = `<!doctype html><title>Sign up</title>
<form method="post" action="/welcome"><input type="email" name="email" autocomplete="username">
<input type="password" name="pw" autocomplete="new-password"><button>Create account</button></form>`;
const WELCOME_HTML = `<!doctype html><title>Welcome</title><h1>Welcome</h1>`;
const PAGES: Record<string, string> = { login: LOGIN_HTML, step1: STEP_HTML, signup: SIGNUP_HTML, welcome: WELCOME_HTML };
const ITEM = { name: 'Extension Test Site', user: 'ext-user', password: 'Ext-p4ssword-7c1e', url: 'https://site.example', totp: 'JBSWY3DPEHPK3PXP' };

test.describe.configure({ mode: 'serial' });

let launched: Browser;
let browser: Browser;
let ctx: BrowserContext;
let extId = '';
let web: Page;
let popup: Page;
let secretKey = '';
let totpSecret = '';
const errors: string[] = [];
const out = mkdtempSync(join(tmpdir(), 'passlatch-ext-'));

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

async function extPage(path: string): Promise<Page> {
  const p = await ctx.newPage();
  p.on('console', (m) => m.type() === 'error' && !/Failed to load resource/.test(m.text()) && errors.push(`${path}: ${m.text()}`));
  p.on('pageerror', (e) => errors.push(`${path}: ${e.message}`));
  await p.goto(`chrome-extension://${extId}/${path}`);
  return p;
}

// Read through the web page: extension origins cannot be granted clipboard-read.
async function clipboard(back: Page): Promise<string> {
  await web.bringToFront();
  const text = await web.evaluate(() => navigator.clipboard.readText());
  await back.bringToFront();
  return text;
}

test.beforeAll(async () => {
  execFileSync('node', ['scripts/build-extension.mjs'], {
    cwd: resolve(import.meta.dirname, '..'),
    env: { ...process.env, PASSLATCH_EXT_OUT: out, PASSLATCH_EXT_TEST_HOSTS: 'http://127.0.0.1/*' },
    stdio: 'ignore',
  });
  const debugPort = String(Number(port) + 1000);
  launched = await chromium.launch({
    channel: 'chrome',
    // Headless by default (Chrome's new headless runs extensions too);
    // PW_HEADED=1 shows the window.
    headless: !process.env.PW_HEADED,
    ignoreDefaultArgs: ['--disable-extensions'],
    // Headless windows default to 800×600, which gives the web app its
    // narrow layout; keep the desktop one.
    args: ['--enable-unsafe-extension-debugging', `--remote-debugging-port=${debugPort}`, '--window-size=1280,900'],
  });
  const cdp = await launched.newBrowserCDPSession();
  ({ id: extId } = (await cdp.send('Extensions.loadUnpacked' as never, { path: join(out, 'chrome') } as never)) as { id: string });
  browser = await chromium.connectOverCDP(`http://127.0.0.1:${debugPort}`);
  ctx = browser.contexts()[0]!;
  await ctx.route(/^http:\/\/(127\.0\.0\.1|localhost):\d+\/(login|step1|signup|welcome)(\?.*)?$/, (r) => {
    const u = new URL(r.request().url());
    if (u.port !== String(SITE_PORT)) return r.fallback();
    return r.fulfill({ contentType: 'text/html', body: PAGES[u.pathname.slice(1)]! });
  });
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: `http://localhost:${port}` });
});

test.afterAll(async () => {
  await browser?.close().catch(() => undefined);
  await launched?.close();
  rmSync(out, { recursive: true, force: true });
});

test('set up the server with one item', async () => {
  web = await ctx.newPage();
  await web.goto(`http://localhost:${port}/`);
  await web.locator('#token').fill('e2e-setup-token-0123456789abcdef');
  await web.getByRole('button', { name: 'Continue' }).click();
  await web.getByRole('radio').nth(0).click();
  await web.getByRole('button', { name: 'Continue' }).click();
  await web.getByRole('button', { name: 'Continue' }).click();
  await web.locator('#ca-email').fill(OWNER.email);
  await web.locator('#ca-pw').fill(OWNER.password);
  await web.locator('#ca-pw2').fill(OWNER.password);
  await web.getByRole('button', { name: 'Create account' }).click();
  await expect(web.getByText('Download Emergency Kit')).toBeVisible({ timeout: 60_000 });
  secretKey = (await web.locator('body').innerText()).match(/A3(?:-[0-9A-Z]{6}){5}/)![0];
  await Promise.all([web.waitForEvent('download'), web.getByText('Download Emergency Kit').click()]);
  const chars = secretKey.slice(3).replace(/-/g, '');
  for (const input of await web.getByLabel(/Character \d+ of the Secret Key/).all()) {
    const n = Number((await input.getAttribute('aria-label'))!.match(/\d+/)![0]);
    await input.fill(chars[n - 1]!);
  }
  await web.getByRole('button', { name: 'Continue to your vault' }).click();
  await web.locator('button.new').click();
  await web.locator('#ed-name').fill(ITEM.name);
  await web.locator('#ed-user').fill(ITEM.user);
  await web.locator('#ed-pw').fill(ITEM.password);
  await web.locator('#ed-url').fill(ITEM.url);
  await web.getByText('Add one-time code or expiry date').click();
  await web.locator('#ed-totp').fill(ITEM.totp);
  await web.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(web.getByRole('heading', { name: ITEM.name })).toBeVisible();
  await web.locator('button.new').click();
  await web.locator('#ed-name').fill(LOGIN.name);
  await web.locator('#ed-user').fill(LOGIN.user);
  await web.locator('#ed-pw').fill(LOGIN.password);
  await web.locator('#ed-url').fill(LOGIN.url);
  await web.getByRole('button', { name: 'Create', exact: true }).click();
  await expect(web.getByRole('heading', { name: LOGIN.name })).toBeVisible();
});

test('connect the extension to the server', async () => {
  popup = await extPage('popup.html');
  await expect(popup.getByRole('heading', { name: 'Connect your server' })).toBeVisible();
  const options = await extPage('options.html');
  await options.locator('#server').fill('http://127.0.0.1:12345');
  await options.getByRole('button', { name: 'Connect' }).click();
  await expect(options.getByRole('status')).toContainText('No passlatch server answered');
  await options.locator('#server').fill(`${SERVER}/some/path`);
  await options.getByRole('button', { name: 'Connect' }).click();
  await expect(options.getByRole('status')).toContainText('Connected to passlatch');
  await expect(options.locator('#server')).toHaveValue(SERVER);
  await options.locator('#clip').selectOption('30');
  await options.close();
});

test('a server that does not answer is named in the error', async () => {
  const settings = (await popup.evaluate(() => chrome.storage.local.get('settings'))).settings as object;
  await popup.evaluate((s) => chrome.storage.local.set({ settings: { ...s, server: 'http://127.0.0.1:9' } }), settings);
  await popup.reload();
  await popup.locator('#email').fill(OWNER.email);
  await popup.locator('#pw').fill(OWNER.password);
  await popup.locator('#sk').fill(secretKey);
  await popup.getByRole('button', { name: 'Sign in' }).click();
  await expect(popup.getByRole('alert')).toContainText('Cannot reach http://127.0.0.1:9', { timeout: 30_000 });
  await popup.evaluate((s) => chrome.storage.local.set({ settings: s }), settings);
});

test('sign in with the Secret Key and see the vault', async () => {
  await popup.reload();
  await popup.locator('#email').fill(OWNER.email);
  await popup.locator('#pw').fill('wrong password entirely');
  await expect(popup.locator('#sk')).toBeVisible(); // new browser: the key is needed
  await popup.locator('#sk').fill(secretKey);
  await popup.getByRole('button', { name: 'Sign in' }).click();
  await expect(popup.getByRole('alert')).toContainText('do not match', { timeout: 60_000 });
  await popup.locator('#pw').fill(OWNER.password);
  await popup.getByRole('button', { name: 'Sign in' }).click();
  // It offers a PIN right away; not now.
  await expect(popup.getByRole('heading', { name: 'Set a PIN' })).toBeVisible({ timeout: 60_000 });
  await popup.getByRole('button', { name: 'Not now' }).click();
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 60_000 });
  await expect(popup.getByText(ITEM.user)).toBeVisible();
});

test('copy a password; the background clears it later', async () => {
  await popup.bringToFront();
  await popup.getByRole('button', { name: `Copy password for ${ITEM.name}` }).click();
  await expect(popup.locator('.toast')).toContainText('Password copied · clears in 30 s');
  expect(await clipboard(popup)).toBe(ITEM.password);
  // Close the popup, as happens when you switch to the page to paste.
  await popup.close();
  await new Promise((r) => setTimeout(r, 36_000));
  popup = await extPage('popup.html');
  expect(await clipboard(popup)).toBe('');
});

test('the popup reopens unlocked and shows an item with its code', async () => {
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 30_000 });
  await popup.getByText(ITEM.name).click();
  await expect(popup.getByRole('heading', { name: ITEM.name })).toBeVisible();
  await expect(popup.getByText('••••••••••••')).toBeVisible();
  await popup.getByRole('button', { name: 'Show password' }).click();
  await expect(popup.getByText(ITEM.password)).toBeVisible();
  const label = await popup.getByLabel(/^One-time code \d{6}/).getAttribute('aria-label');
  const shown = label!.match(/\d{6}/)![0];
  expect([totpCode(ITEM.totp), totpCode(ITEM.totp, -1)]).toContain(shown);
  await popup.getByRole('button', { name: 'Copy one-time code' }).click();
  await expect(popup.locator('.toast')).toContainText('Code copied');
  expect([totpCode(ITEM.totp), totpCode(ITEM.totp, 1)]).toContain(await clipboard(popup));
  await popup.getByRole('button', { name: 'Back' }).click();
  await popup.getByLabel('Search your vault').fill('no such thing');
  await expect(popup.getByText('Nothing matches.')).toBeVisible();
  await popup.getByLabel('Search your vault').fill('extension test');
  await expect(popup.getByText(ITEM.name)).toBeVisible();
});

async function siteTab(url: string): Promise<{ site: Page; tab: number }> {
  // Tab URLs are only visible with host permission, so find the new tab by id.
  const ids = () => popup.evaluate(async () => (await chrome.tabs.query({})).map((t) => t.id!));
  const before = new Set(await ids());
  const site = await ctx.newPage();
  await site.goto(url);
  const tab = (await ids()).find((id) => !before.has(id))!;
  return { site, tab };
}

const field = (p: Page, name: string) => p.locator(`[name=${name}]`).inputValue();

test('fill fills the login form of the matching site, and only that', async () => {
  const { site, tab } = await siteTab(LOGIN.url);
  await popup.goto(`chrome-extension://${extId}/popup.html?tab=${tab}`);
  await expect(popup.getByRole('heading', { name: `On 127.0.0.1` })).toBeVisible({ timeout: 30_000 });
  await expect(popup.getByRole('button', { name: `Fill ${LOGIN.name}` })).toBeVisible();
  await expect(popup.getByRole('button', { name: `Fill ${ITEM.name}` })).toHaveCount(0);
  await popup.getByRole('button', { name: `Fill ${LOGIN.name}` }).click();
  await expect(popup.locator('.toast')).toContainText('Filled username and password');
  expect(await field(site, 'username')).toBe(LOGIN.user);
  expect(await field(site, 'password')).toBe(LOGIN.password);
  expect(await field(site, 'trap')).toBe(''); // hidden: never filled
  expect(await field(site, 'q')).toBe(''); // outside the form
  expect(await site.evaluate(() => (window as unknown as { seen: number }).seen)).toBeGreaterThanOrEqual(2);

  // Enter in the search box fills the best match too.
  await site.reload();
  await popup.reload();
  await expect(popup.getByText('Press Enter to fill Local Login.')).toBeVisible({ timeout: 30_000 });
  await popup.getByLabel('Search your vault').press('Enter');
  await expect(popup.locator('.toast')).toContainText('Filled username and password');
  expect(await field(site, 'password')).toBe(LOGIN.password);
  await site.close();

  // A first sign-in step: only the email field, never the search box.
  const step = await siteTab(`${SITE}/step1`);
  await popup.goto(`chrome-extension://${extId}/popup.html?tab=${step.tab}`);
  await popup.getByRole('button', { name: `Fill ${LOGIN.name}` }).click();
  await expect(popup.locator('.toast')).toContainText('Filled username');
  expect(await field(step.site, 'identifier')).toBe(LOGIN.user);
  expect(await field(step.site, 'q')).toBe('');
  await step.site.close();

  // Another host (localhost is not 127.0.0.1): nothing is offered.
  const other = await siteTab(`http://localhost:${SITE_PORT}/login`);
  await popup.goto(`chrome-extension://${extId}/popup.html?tab=${other.tab}`);
  await expect(popup.getByText(LOGIN.name)).toBeVisible({ timeout: 30_000 });
  await expect(popup.getByRole('button', { name: /^Fill / })).toHaveCount(0);
  await popup.getByText(LOGIN.name).click();
  await expect(popup.getByRole('heading', { name: LOGIN.name })).toBeVisible();
  await expect(popup.getByRole('button', { name: 'Fill', exact: true })).toHaveCount(0);
  expect(await field(other.site, 'password')).toBe('');
  await other.site.close();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
});

test('the button in a login field lists this site\'s logins and fills one', async () => {
  const opts = await extPage('options.html');
  await opts.locator('#inline-menu').check();
  await opts.locator('#save-logins').check();
  await expect
    .poll(() => opts.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).map((s) => s.id)))
    .toEqual(['passlatch-inline']);
  await opts.close();

  const site = await ctx.newPage();
  await site.goto(LOGIN.url);
  await site.locator('[name=username]').click();
  await site.getByRole('button', { name: 'Open passlatch' }).click();
  const menu = site.frameLocator('iframe[title="passlatch"]');
  await expect(menu.getByRole('button', { name: `Fill ${LOGIN.name}` })).toBeVisible({ timeout: 30_000 });
  await expect(menu.getByRole('button', { name: `Fill ${ITEM.name}` })).toHaveCount(0); // another site's
  await site.waitForTimeout(700); // a click right as the menu appears is not trusted
  await menu.getByRole('button', { name: `Fill ${LOGIN.name}` }).click();
  await expect(site.locator('iframe[title="passlatch"]')).toHaveCount(0);
  expect(await field(site, 'username')).toBe(LOGIN.user);
  expect(await field(site, 'password')).toBe(LOGIN.password);
  expect(await field(site, 'trap')).toBe('');
  expect(await field(site, 'q')).toBe('');

  // The page makes the menu see-through to trick a click: it closes instead.
  await site.reload();
  await site.locator('[name=password]').click();
  await site.getByRole('button', { name: 'Open passlatch' }).click();
  await expect(menu.getByRole('button', { name: `Fill ${LOGIN.name}` })).toBeVisible({ timeout: 30_000 });
  await site.evaluate(() => document.querySelectorAll<HTMLElement>('div[popover]').forEach((d) => (d.style.opacity = '0')));
  await expect(site.locator('iframe[title="passlatch"]')).toHaveCount(0);
  expect(await field(site, 'password')).toBe('');

  // No button in a search box.
  await site.locator('[name=q]').click();
  await expect(site.getByRole('button', { name: 'Open passlatch' })).toHaveCount(0);

  // Locked: the menu unlocks in place, without a way to sign out from the page.
  await popup.getByRole('button', { name: 'Lock' }).click();
  await site.reload();
  await site.locator('[name=username]').click();
  await site.getByRole('button', { name: 'Open passlatch' }).click();
  await expect(menu.getByRole('heading', { name: 'Locked' })).toBeVisible({ timeout: 30_000 });
  await expect(menu.getByRole('button', { name: 'Sign out' })).toHaveCount(0);
  await menu.locator('#pw').fill(OWNER.password);
  await menu.getByRole('button', { name: 'Unlock', exact: true }).click();
  await expect(menu.getByRole('button', { name: `Fill ${LOGIN.name}` })).toBeVisible({ timeout: 30_000 });
  await site.close();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
});

test('signing in on a site offers to save the login, then to update it', async () => {
  const NEW = { user: 'new-user@example.test', password: 'Saved-p4ss-31a9', changed: 'Changed-p4ss-77c2' };
  const site = await ctx.newPage();
  const bar = site.frameLocator('iframe[title="passlatch: save this login?"]');
  const signUp = async (password: string) => {
    await site.goto(`${SITE}/signup`);
    await site.locator('[name=email]').fill(NEW.user);
    await site.locator('[name=pw]').fill(password);
    await site.getByRole('button', { name: 'Create account' }).click();
    await expect(site.getByRole('heading', { name: 'Welcome' })).toBeVisible();
  };

  await signUp(NEW.password);
  await expect(bar.getByText('Save this login for 127.0.0.1?')).toBeVisible({ timeout: 30_000 });
  await expect(bar.locator('#sv-user')).toHaveValue(NEW.user);
  await expect(bar.getByText(NEW.password)).toHaveCount(0); // hidden until asked
  await site.waitForTimeout(700);
  await bar.getByRole('button', { name: 'Save', exact: true }).click();
  await expect(bar.getByText('Saved to your vault.')).toBeVisible();
  await expect(site.locator('iframe[title^="passlatch: save"]')).toHaveCount(0, { timeout: 10_000 });

  await signUp(NEW.changed);
  await expect(bar.getByText('Update the password for 127.0.0.1?')).toBeVisible({ timeout: 30_000 });
  await site.waitForTimeout(700);
  await bar.getByRole('button', { name: 'Update' }).click();
  await expect(bar.getByText('Password updated.')).toBeVisible();
  await expect(site.locator('iframe[title^="passlatch: save"]')).toHaveCount(0, { timeout: 10_000 });

  // The same login again: nothing to ask, and nothing left waiting.
  await signUp(NEW.changed);
  await site.waitForTimeout(5000);
  await expect(site.locator('iframe[title^="passlatch: save"]')).toHaveCount(0);
  expect(await popup.evaluate(async () => (await chrome.storage.session.get('captures')).captures ?? {})).toEqual({});
  await site.close();

  await popup.goto(`chrome-extension://${extId}/popup.html`);
  await popup.getByLabel('Search your vault').fill(NEW.user);
  await popup.getByText('127.0.0.1').first().click();
  await popup.getByRole('button', { name: 'Show password' }).click();
  await expect(popup.getByText(NEW.changed)).toBeVisible();
  await popup.goto(`chrome-extension://${extId}/popup.html`);
});

test('a login saved by the extension can be edited in the web vault', async () => {
  await web.bringToFront();
  await web.reload();
  await web.locator('input[type=password]').fill(OWNER.password);
  await web.locator('input[type=password]').press('Enter');
  await web.getByText('new-user@example.test').first().click();
  await web.getByRole('button', { name: 'Edit' }).click();
  await web.locator('#ed-name').fill('Saved from a site');
  await web.getByRole('button', { name: 'Save changes' }).click();
  await expect(web.getByText('Saved', { exact: true }).first()).toBeVisible();
  await expect(web.getByRole('heading', { name: 'Saved from a site' })).toBeVisible();
});

test('lock wipes the keys; unlock needs only the password', async () => {
  await popup.getByRole('button', { name: 'Lock' }).click();
  await expect(popup.getByRole('heading', { name: 'Locked' })).toBeVisible();
  // The keys are gone from session storage, the sign-in stays.
  const stored = await popup.evaluate(() => chrome.storage.session.get(null));
  expect(stored.keys).toBeUndefined();
  expect(stored.auth).toBeTruthy();
  await popup.reload();
  await expect(popup.getByRole('heading', { name: 'Locked' })).toBeVisible();
  await popup.locator('#pw').fill('not it');
  await popup.getByRole('button', { name: 'Unlock' }).click();
  await expect(popup.getByRole('alert')).toContainText('do not match', { timeout: 60_000 });
  await popup.locator('#pw').fill(OWNER.password);
  await popup.getByRole('button', { name: 'Unlock' }).click();
  await popup.getByRole('button', { name: 'Not now' }).click(); // the PIN offer
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 60_000 });
});

async function quickSettings(): Promise<Page> {
  const opts = await extPage('options.html');
  await expect(opts.getByRole('heading', { name: 'PIN unlock' })).toBeVisible();
  return opts;
}

test('a PIN unlocks the locked extension; five wrong PINs turn it off', async () => {
  const opts = await quickSettings();
  await opts.locator('.opt').filter({ has: opts.getByText('PIN', { exact: true }) }).getByRole('button', { name: 'Set up' }).click();
  await opts.locator('#qpw').fill(OWNER.password);
  await opts.locator('#qpin').fill('482913');
  await opts.locator('#qpin2').fill('482914');
  await opts.getByRole('button', { name: 'Save PIN' }).click();
  await expect(opts.getByRole('alert')).toContainText('do not match');
  await opts.locator('#qpin2').fill('482913');
  await opts.locator('#qpw').fill('not my password');
  await opts.getByRole('button', { name: 'Save PIN' }).click();
  await expect(opts.getByRole('alert')).toContainText('not right', { timeout: 60_000 });
  await opts.locator('#qpw').fill(OWNER.password);
  await opts.locator('#qpin').fill('482913');
  await opts.locator('#qpin2').fill('482913');
  await opts.getByRole('button', { name: 'Save PIN' }).click();
  await expect(opts.getByRole('status')).toContainText('PIN unlock is on', { timeout: 60_000 });
  // The PIN-sealed keys stay in memory (storage.session), never on disk.
  expect(Object.keys(((await opts.evaluate(() => chrome.storage.session.get('quick'))).quick ?? {}) as object)).toEqual([OWNER.email]);
  expect(await pinOnDisk(opts)).toBe(false);
  await opts.close();

  await popup.bringToFront();
  await popup.getByRole('button', { name: 'Lock' }).click();
  await expect(popup.locator('#pin')).toBeVisible();
  await popup.locator('#pin').fill('111222');
  await popup.getByRole('button', { name: 'Unlock with PIN' }).click();
  await expect(popup.getByRole('alert')).toContainText('4 tries left', { timeout: 30_000 });
  await popup.locator('#pin').fill('482913');
  await popup.getByRole('button', { name: 'Unlock with PIN' }).click();
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 30_000 });

  // While locked with a PIN set, the background keeps the server session alive.
  await popup.getByRole('button', { name: 'Lock' }).click();
  await expect(popup.locator('#pin')).toBeVisible();
  await popup.evaluate(() => chrome.storage.session.set({ lastPing: 0 }));
  await expect.poll(async () => ((await popup.evaluate(() => chrome.storage.session.get('lastPing'))).lastPing as number) > 0, { timeout: 75_000 }).toBe(true);
  expect((await popup.evaluate(() => chrome.storage.session.get('auth'))).auth).toBeTruthy();

  for (const left of [4, 3, 2, 1]) {
    await popup.locator('#pin').fill('000111');
    await popup.getByRole('button', { name: 'Unlock with PIN' }).click();
    await expect(popup.getByRole('alert')).toContainText(left === 1 ? 'One try left' : `${left} tries left`, { timeout: 30_000 });
  }
  await popup.locator('#pin').fill('000111');
  await popup.getByRole('button', { name: 'Unlock with PIN' }).click();
  await expect(popup.getByRole('alert')).toContainText('PIN unlock is turned off', { timeout: 30_000 });
  await expect(popup.locator('#pin')).toHaveCount(0);
  await popup.locator('#pw').fill(OWNER.password);
  await popup.getByRole('button', { name: 'Unlock' }).click();
  // With the PIN gone, it offers to set one again.
  await expect(popup.getByRole('heading', { name: 'Set a PIN' })).toBeVisible({ timeout: 60_000 });
  await popup.getByRole('button', { name: 'Not now' }).click();
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 60_000 });
});

test('with an authenticator app, sign-in asks for its code', async () => {
  // Turn it on in the web vault.
  await web.bringToFront();
  await web.getByRole('button', { name: /^Account:/ }).click();
  await web.getByRole('menuitem', { name: /Settings/ }).click();
  await web.getByText('Security', { exact: true }).first().click();
  await web.getByRole('button', { name: 'Set up' }).click();
  await web.getByRole('dialog').getByLabel('Master password').fill(OWNER.password);
  await web.getByRole('dialog').getByRole('button', { name: 'Continue' }).click();
  totpSecret = (await web.getByLabel('Setup key', { exact: true }).innerText()).replace(/\s/g, '');
  await web.locator('#totp-code').fill(totpCode(totpSecret));
  await web.getByRole('button', { name: 'Turn on' }).click();
  await expect(web.getByText('Authenticator app turned on').first()).toBeVisible();

  await popup.bringToFront();
  await popup.getByRole('button', { name: 'Sign out' }).click();
  await expect(popup.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  expect(await popup.evaluate(() => chrome.storage.session.get(null))).toEqual({});
  // Signing out also turns off PIN unlock (it lived in storage.session).
  expect(await pinOnDisk(popup)).toBe(false);
  await popup.locator('#pw').fill(OWNER.password);
  await expect(popup.locator('#sk')).toHaveCount(0); // kept on this browser now
  await popup.getByRole('button', { name: 'Sign in' }).click();
  await expect(popup.getByRole('heading', { name: 'Two-step sign-in' })).toBeVisible({ timeout: 60_000 });
  await popup.locator('#code').fill(totpCode(totpSecret) === '000000' ? '111111' : '000000');
  await popup.getByRole('button', { name: 'Continue' }).click();
  await expect(popup.getByRole('alert')).toContainText('not right');
  await popup.locator('#code').fill(totpCode(totpSecret, 1)); // the setup code is used up
  await popup.getByRole('button', { name: 'Continue' }).click();

  // Straight after sign-in: set a PIN, then the PIN alone unlocks.
  await expect(popup.getByRole('heading', { name: 'Set a PIN' })).toBeVisible({ timeout: 60_000 });
  await popup.locator('#npin').fill('123456');
  await popup.locator('#npin2').fill('123456');
  await popup.getByRole('button', { name: 'Save PIN' }).click();
  await expect(popup.getByRole('alert')).toContainText('too easy');
  await popup.locator('#npin').fill('739204');
  await popup.locator('#npin2').fill('739205');
  await popup.getByRole('button', { name: 'Save PIN' }).click();
  await expect(popup.getByRole('alert')).toContainText('do not match');
  await popup.locator('#npin').fill('739204');
  await popup.locator('#npin2').fill('739204');
  await popup.getByRole('button', { name: 'Save PIN' }).click();
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 60_000 });
  await popup.getByRole('button', { name: 'Lock' }).click();
  await popup.locator('#pin').fill('739204');
  await popup.getByRole('button', { name: 'Unlock with PIN' }).click();
  await expect(popup.getByText(ITEM.name)).toBeVisible({ timeout: 30_000 });
});

test('the background locks the vault after the auto-lock time', async () => {
  const settings = (await popup.evaluate(() => chrome.storage.local.get('settings'))).settings as object;
  await popup.evaluate((s) => chrome.storage.local.set({ settings: { ...s, autoLockMinutes: 1 } }), settings);
  await popup.evaluate(() => chrome.storage.session.set({ lastUsed: Date.now() - 2 * 60_000 }));
  // The background checks once a minute; the open popup follows it.
  await expect(popup.getByRole('heading', { name: 'Locked' })).toBeVisible({ timeout: 75_000 });
  expect((await popup.evaluate(() => chrome.storage.session.get(null))).keys).toBeUndefined();
});

test('no script or CSP errors in the extension', () => {
  expect(errors).toEqual([]);
});

/** Whether anything of PIN unlock is in storage.local or IndexedDB. */
async function pinOnDisk(p: Page): Promise<boolean> {
  return p.evaluate(async () => {
    if ('quickUnlock' in (await chrome.storage.local.get(null))) return true;
    const db = await new Promise<IDBDatabase>((ok, ko) => {
      const r = indexedDB.open('passlatch-device');
      r.onsuccess = () => ok(r.result);
      r.onerror = () => ko(r.error);
    });
    if (!db.objectStoreNames.contains('meta')) return false;
    const ks = await new Promise<IDBValidKey[]>((ok, ko) => {
      const r = db.transaction('meta').objectStore('meta').getAllKeys();
      r.onsuccess = () => ok(r.result);
      r.onerror = () => ko(r.error);
    });
    db.close();
    return ks.some((k) => String(k).startsWith('quick:'));
  });
}
