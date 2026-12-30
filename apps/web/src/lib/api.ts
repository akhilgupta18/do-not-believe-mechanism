import { localizeUtcTimes } from './format';
/**
 * The single HTTP client for the console. Every request:
 *  - is same-origin with cookies (`credentials: 'same-origin'`),
 *  - sends/receives JSON,
 *  - carries `X-CSRF-Token` on state-changing methods (double-submit cookie),
 *  - turns the API error envelope `{ error: { code, message, details, requestId } }` into a typed `ApiError`.
 */

export interface FieldError {
  path: string;
  message: string;
}

export class ApiError extends Error {
  readonly code: string;
  readonly details: unknown;
  readonly requestId?: string;
  readonly status: number;

  constructor(p: { code: string; message: string; details?: unknown; requestId?: string; status: number }) {
    super(localizeUtcTimes(p.message)); // times in server messages are UTC: show them in the viewer's time zone
    this.name = 'ApiError';
    this.code = p.code;
    this.details = p.details;
    this.requestId = p.requestId;
    this.status = p.status;
  }

  /** Validation errors from `details.fields[]`, keyed by dotted path. */
  get fields(): Record<string, string> {
    const d = this.details as { fields?: FieldError[] } | undefined;
    const out: Record<string, string> = {};
    for (const f of d?.fields ?? []) if (f && typeof f.path === 'string' && !(f.path in out)) out[f.path] = f.message;
    return out;
  }
}

export const isApiError = (e: unknown): e is ApiError => e instanceof ApiError;
/** Someone else saved while this page was open: nothing was saved, and the page has to show what is there now. */
export const changedMeanwhile = (e: unknown) =>
  isApiError(e) && (e.details as { reason?: string } | undefined)?.reason === 'CHANGED_MEANWHILE';

/** Human message for any thrown value. */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return 'Something went wrong.';
}

let csrfToken: string | null = null;
export function setCsrfToken(t: string | null) {
  csrfToken = t;
}
export function getCsrfToken(): string | null {
  if (csrfToken) return csrfToken;
  // Fallback: the CSRF cookie is intentionally readable (double-submit pattern).
  const m = /(?:^|;\s*)(?:__Host-)?dnb_csrf=([^;]+)/.exec(typeof document !== 'undefined' ? document.cookie : '');
  return m ? decodeURIComponent(m[1]!) : null;
}

type Query = Record<string, string | number | boolean | null | undefined>;
export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: Query;
  signal?: AbortSignal;
  /** Asked by the page itself, not by a click: doesn't keep the sign-in alive. */
  background?: boolean;
}

export function withQuery(path: string, query?: Query): string {
  if (!query) return path;
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  const s = qs.toString();
  return s ? `${path}${path.includes('?') ? '&' : '?'}${s}` : path;
}

let refreshCsrf: (() => Promise<boolean>) | null = null;
/** The session provider registers how to obtain a fresh CSRF token (used once on CSRF_FAILED); false: don't send it again. */
export function onCsrfRefresh(fn: (() => Promise<boolean>) | null) {
  refreshCsrf = fn;
}

/**
 * The sign-in endpoints: there a 401 is an answer about the credentials just typed. Recovery too: its page explains
 * why this sign-in ended. Everything else under /api/auth (passkeys, authenticator, SSO link) needs a live session.
 */
const ANSWERS_401_ITSELF =
  /^\/api\/auth\/(session|providers|login|mfa|logout|emergency|accept-invite|password-reset|step-up|passkeys\/login\/\w+|recovery(\/\w+)?)$/;
let sessionLost: (() => void) | null = null;
/** The session provider registers what to do when the server says the session is over (expired, revoked, signed out elsewhere). */
export function onSessionLost(fn: (() => void) | null) {
  sessionLost = fn;
}

let reauth: ((message: string) => void) | null = null;
/** What to do when a change needs a recent sign-in (ReauthDialog). The sign-in cards under Security ask in their own place. */
/** Before a long form whose last step needs it. */
export const askReauth = (message: string) => reauth?.(message);
export function onReauthNeeded(fn: ((message: string) => void) | null) {
  reauth = fn;
}

async function send<T>(path: string, opts: RequestOptions, retried: boolean): Promise<T> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (method !== 'GET') {
    const t = getCsrfToken();
    if (t) headers['X-CSRF-Token'] = t;
  }
  if (opts.background) headers['X-DNB-Background'] = '1';
  let res: Response;
  let text: string;
  try {
    res = await fetch(withQuery(path, opts.query), {
      method,
      headers,
      credentials: 'same-origin',
      signal: opts.signal,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    text = await res.text();
  } catch (e) {
    if ((e as Error)?.name === 'AbortError') throw e;
    throw new ApiError({
      code: 'NETWORK_ERROR',
      message: 'Could not reach the server. Check your connection and try again.',
      status: 0,
    });
  }
  let data: unknown = undefined;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const env =
      (data && typeof data === 'object'
        ? (data as { error?: { code?: string; message?: string; details?: unknown; requestId?: string } }).error
        : undefined) ?? undefined;
    const err = new ApiError({
      code: env?.code ?? (res.status === 404 ? 'NOT_FOUND' : res.status >= 500 ? 'INTERNAL' : 'ERROR'),
      message: env?.message ?? `Request failed (${res.status}).`,
      details: env?.details,
      requestId: env?.requestId ?? res.headers.get('x-request-id') ?? undefined,
      status: res.status,
    });
    if (err.code === 'CSRF_FAILED' && !retried && refreshCsrf) {
      if (await refreshCsrf()) return send<T>(path, opts, true);
    }
    if (err.status === 401 && err.code === 'UNAUTHENTICATED' && !ANSWERS_401_ITSELF.test(path)) sessionLost?.();
    if (err.code === 'REAUTH_REQUIRED' && !path.startsWith('/api/auth/')) reauth?.(err.message);
    throw err;
  }
  return data as T;
}

export function api<T = unknown>(path: string, opts: RequestOptions = {}): Promise<T> {
  return send<T>(path, opts, false);
}

export const http = {
  get: <T = unknown>(path: string, query?: Query, signal?: AbortSignal) => api<T>(path, { query, signal }),
  post: <T = unknown>(path: string, body?: unknown) => api<T>(path, { method: 'POST', body: body ?? {} }),
  put: <T = unknown>(path: string, body?: unknown) => api<T>(path, { method: 'PUT', body: body ?? {} }),
  patch: <T = unknown>(path: string, body?: unknown) => api<T>(path, { method: 'PATCH', body: body ?? {} }),
  del: <T = unknown>(path: string) => api<T>(path, { method: 'DELETE' }),
};
