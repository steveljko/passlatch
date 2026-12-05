// Sends the API client's requests to the configured server with the
// session token as a bearer token. The extension never uses cookies: the
// server hands a token to requests marked as coming from the extension.
import { setBackend } from '../../lib/api/client';

let server = '';
let token: string | null = null;

export function setServer(origin: string): void {
  server = origin;
}

export function setToken(t: string | null): void {
  token = t;
}

export function installTransport(): void {
  setBackend(async (req) => {
    if (!server) throw new TypeError('no server configured');
    const u = new URL(req.url);
    const headers = new Headers(req.headers);
    headers.set('X-Passlatch-Client', 'extension');
    if (token) headers.set('Authorization', `Bearer ${token}`);
    const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : await req.arrayBuffer();
    return fetch(server + u.pathname + u.search, {
      method: req.method,
      headers,
      body,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      signal: req.signal,
    });
  });
}
