import { mount } from 'svelte';
import '../app.css';
import './frame.css';
import { initSodium } from '../lib/crypto/sodium';
import SaveBar from './SaveBar.svelte';
import { installTransport } from './lib/transport';

installTransport();
await initSodium();
mount(SaveBar, { target: document.getElementById('app')! });
