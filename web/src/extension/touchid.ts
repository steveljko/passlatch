// A small window for Touch ID: the toolbar popup closes when the system's
// Touch ID prompt takes focus, so the WebAuthn request runs here instead.
import { mount } from 'svelte';
import '../app.css';
import { initSodium } from '../lib/crypto/sodium';
import TouchIdWindow from './TouchIdWindow.svelte';
import { installTransport } from './lib/transport';

installTransport();
await initSodium();
mount(TouchIdWindow, { target: document.getElementById('app')! });
