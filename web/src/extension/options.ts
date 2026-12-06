import { mount } from 'svelte';
import '../app.css';
import { initSodium } from '../lib/crypto/sodium';
import Options from './Options.svelte';

await initSodium();

mount(Options, { target: document.getElementById('app')! });
