// The API client, generated from ../api/openapi.yaml (npm run gen:api).
// This wrapper adds the CSRF header, turns errors into ApiError, and tells
// the app about 401 (signed out) and 423 (server needs setup). It never
// retries a request that changes data.
import createClient, { type Middleware } from 'openapi-fetch';
import type { components, paths } from './schema';

export type Schemas = components['schemas'];
export type ServerInfo = Schemas['ServerInfo'];
export type Session = Schemas['Session'];
export type KeyMaterial = Schemas['KeyMaterial'];
export type ApiItem = Schemas['Item'];
export type User = Schemas['User'];

export const CSRF_HEADER = 'X-Passlatch-CSRF';
export const API_BASE = '/api/v1';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly currentVersion?: number,
  ) {
    super(message);
    this.name = 'ApiError';
  }
  get isNetwork(): boolean {
    return this.status === 0;
  }
}

type Fetch = (req: Request) => Promise<Response>;

let backend: Fetch = (req) => globalThis.fetch(req);
let csrf: string | null = null;
const listeners = { unauthorized: new Set<() => void>(), setup: new Set<() => void>() };

/** Swap the transport (the mock backend uses this). */
export function setBackend(f: Fetch): void {
  backend = f;
}

export function setCsrf(token: string | null): void {
  csrf = token;
}

export function on(event: keyof typeof listeners, fn: () => void): () => void {
  listeners[event].add(fn);
  return () => listeners[event].delete(fn);
}

// Routes where 401 is an answer, not "your session is gone".
const QUIET_401 = ['/auth/', '/setup', '/session'];

const middleware: Middleware = {
  onRequest({ request }) {
    if (csrf && request.method !== 'GET' && request.method !== 'HEAD') request.headers.set(CSRF_HEADER, csrf);
    return request;
  },
  onResponse({ request, response }) {
    const path = new URL(request.url).pathname.slice(API_BASE.length);
    if (response.status === 401 && !QUIET_401.some((p) => path.startsWith(p))) listeners.unauthorized.forEach((f) => f());
    if (response.status === 423) listeners.setup.forEach((f) => f());
    return response;
  },
};

// Same origin as the page; outside a browser (tests) a placeholder origin.
const origin = typeof location !== 'undefined' ? location.origin : 'http://passlatch.test';

export const api = createClient<paths>({
  baseUrl: origin + API_BASE,
  fetch: (req: Request) => backend(req),
  credentials: 'same-origin',
});
api.use(middleware);

type Result<T> = { data?: T; error?: unknown; response: Response };

/** Return the body or throw an ApiError. Network failures become status 0. */
export async function call<T>(p: Promise<Result<T>>): Promise<T> {
  let r: Result<T>;
  try {
    r = await p;
  } catch (err) {
    throw new ApiError(0, 'network', err instanceof Error ? err.message : 'network error');
  }
  if (r.response.ok) return r.data as T;
  const e = (r.error as { error?: { code?: string; message?: string; currentVersion?: number } } | undefined)?.error;
  throw new ApiError(r.response.status, e?.code ?? 'error', e?.message ?? r.response.statusText, e?.currentVersion);
}
