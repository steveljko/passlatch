import { mount } from 'svelte';
import '../app.css';
import './popup.css';
import { initSodium } from '../lib/crypto/sodium';
import Popup from './Popup.svelte';
import { installTransport } from './lib/transport';

installTransport();
await initSodium();
mount(Popup, { target: document.getElementById('app')! });
