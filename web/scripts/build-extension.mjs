// Builds the browser extension into dist-extension/{chrome,firefox} and packs
// each into a zip: load the folder unpacked while testing, or upload the zip.
import { execFileSync } from 'node:child_process';
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const here = resolve(import.meta.dirname, '..');
const out = resolve(here, process.env.PASSLATCH_EXT_OUT ?? 'dist-extension');
// Tests only: grant these hosts at install, so no permission prompt is needed.
const testHosts = process.env.PASSLATCH_EXT_TEST_HOSTS?.split(',').filter(Boolean) ?? [];
const { version } = JSON.parse(readFileSync(resolve(here, 'package.json'), 'utf8'));

execFileSync('npx', ['vite', 'build', '-c', 'vite.extension.config.ts', '--logLevel', 'warn', '--outDir', resolve(out, 'build')], { cwd: here, stdio: 'inherit' });
execFileSync('npx', ['vite', 'build', '-c', 'vite.content.config.ts', '--logLevel', 'warn', '--outDir', resolve(out, 'build')], { cwd: here, stdio: 'inherit' });

const icons = { 16: 'icons/icon-16.png', 32: 'icons/icon-32.png', 48: 'icons/icon-48.png', 128: 'icons/icon-128.png' };
const common = {
  manifest_version: 3,
  name: 'passlatch',
  short_name: 'passlatch',
  description: 'Your self-hosted passlatch vault in the toolbar and in login fields: fill, save, copy and one-time codes.',
  version,
  icons,
  action: { default_popup: 'popup.html', default_title: 'passlatch', default_icon: icons },
  options_ui: { page: 'options.html', open_in_tab: true },
  // Nothing on web pages until you ask: opening the popup lets it read the
  // current tab's address and, when you press Fill, fill that tab (activeTab
  // with scripting). It talks only to the server you allow. The button in
  // login fields and the save offer are off until turned on in the
  // settings, which asks for the optional permission for all sites.
  permissions: ['storage', 'alarms', 'idle', 'activeTab', 'scripting', 'clipboardWrite'],
  commands: {
    _execute_action: { suggested_key: { default: 'Ctrl+Shift+L', mac: 'Command+Shift+L' }, description: 'Open passlatch (then Enter fills this site)' },
  },
  optional_host_permissions: ['http://*/*', 'https://*/*'],
  // The menu and save bar are framed in web pages by the in-page script.
  web_accessible_resources: [{ resources: ['menu.html', 'save.html'], matches: ['http://*/*', 'https://*/*'] }],
  ...(testHosts.length ? { host_permissions: testHosts } : {}),
  content_security_policy: { extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'self'" },
};

const targets = {
  chrome: {
    ...common,
    minimum_chrome_version: '120',
    permissions: [...common.permissions, 'offscreen'],
    background: { service_worker: 'background.js', type: 'module' },
  },
  firefox: {
    ...common,
    background: { scripts: ['background.js'], type: 'module' },
    browser_specific_settings: {
      gecko: { id: 'passlatch@passlatch.local', strict_min_version: '140.0', data_collection_permissions: { required: ['none'] } },
      gecko_android: { strict_min_version: '142.0' },
    },
  },
};

for (const [name, manifest] of Object.entries(targets)) {
  const dir = resolve(out, name);
  rmSync(dir, { recursive: true, force: true });
  cpSync(resolve(out, 'build'), dir, { recursive: true });
  if (name === 'firefox') rmSync(resolve(dir, 'offscreen.html'));
  writeFileSync(resolve(dir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  const zip = resolve(out, `passlatch-${name}-${version}.zip`);
  rmSync(zip, { force: true });
  execFileSync('zip', ['-qr', '-X', zip, '.'], { cwd: dir });
  console.log(`${name}: ${dir}\n        ${zip}`);
}
rmSync(resolve(out, 'build'), { recursive: true, force: true });
