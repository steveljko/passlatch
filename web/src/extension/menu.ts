import { mount } from 'svelte';
import '../app.css';
import './frame.css';
import { initSodium } from '../lib/crypto/sodium';
import InlineMenu from './InlineMenu.svelte';
import { installTransport } from './lib/transport';

installTransport();
await initSodium();
mount(InlineMenu, { target: document.getElementById('app')! });
