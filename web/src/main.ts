import { mount } from 'svelte';
import './app.css';
import App from './App.svelte';
import { initSodium } from './lib/crypto/sodium';
import { applyTheme } from './lib/prefs/prefs.svelte';

applyTheme();

// Mount at once so the background is painted while the crypto library
// loads; App boots when it is ready.
const ready = (async () => {
  await initSodium();
  if (import.meta.env.MODE === 'mock') {
    const { installMock } = await import('./lib/vault/mock/seed');
    await installMock();
  }
})();

mount(App, { target: document.getElementById('app')!, props: { ready } });
