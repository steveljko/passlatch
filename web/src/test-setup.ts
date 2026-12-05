import 'fake-indexeddb/auto';
import { initSodium } from './lib/crypto/sodium';

await initSodium();
