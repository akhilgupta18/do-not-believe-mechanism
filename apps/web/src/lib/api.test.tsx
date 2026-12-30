import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, http, onCsrfRefresh, setCsrfToken } from './api';
import { json, mockFetch } from '../test/utils';

afterEach(() => {
  setCsrfToken(null);
  onCsrfRefresh(null);
  vi.unstubAllGlobals();
});

describe('api client', () => {
  it('sends X-CSRF-Token, JSON and same-origin credentials on POST', async () => {
    setCsrfToken('tok-123');
    const m = mockFetch([{ method: 'POST', path: '/api/things', handler: () => json(201, { id: 'x' }) }]);
    const r = await http.post<{ id: string }>('/api/things', { a: 1 });
    expect(r).toEqual({ id: 'x' });
    const c = m.calls[0]!;
    expect(c.headers['x-csrf-token']).toBe('tok-123');
    expect(c.headers['content-type']).toBe('application/json');
    expect(c.init.credentials).toBe('same-origin');
    expect(c.body).toEqual({ a: 1 });
  });

  it('does not send the CSRF header on GET, and serialises query params', async () => {
    setCsrfToken('tok-123');
    const m = mockFetch([{ path: '/api/users', handler: () => ({ items: [] }) }]);
    await http.get('/api/users', { q: 'ali', status: undefined, limit: 5 });
    expect(m.calls[0]!.headers['x-csrf-token']).toBeUndefined();
    expect(m.calls[0]!.url).toBe('/api/users?q=ali&limit=5');
  });

  it('falls back to the dnb_csrf cookie when no token was set', async () => {
    document.cookie = 'dnb_csrf=cookie-tok; path=/';
    const m = mockFetch([{ method: 'DELETE', path: '/api/x', handler: () => ({ ok: true }) }]);
    await http.del('/api/x');
    expect(m.calls[0]!.headers['x-csrf-token']).toBe('cookie-tok');
  });

  it('parses the error envelope into a typed ApiError', async () => {
    mockFetch([
      {
        method: 'POST',
        path: '/api/apps',
        handler: () =>
          json(400, {
            error: {
              code: 'VALIDATION_FAILED',
              message: 'Some fields are missing or invalid.',
              details: { fields: [{ path: 'internalHost', message: 'Enter a hostname' }] },
              requestId: 'req-42',
            },
          }),
      },
    ]);
    const err = (await http.post('/api/apps', {}).catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe('VALIDATION_FAILED');
    expect(err.status).toBe(400);
    expect(err.requestId).toBe('req-42');
    expect(err.message).toBe('Some fields are missing or invalid.');
    expect(err.fields).toEqual({ internalHost: 'Enter a hostname' });
  });

  it('refreshes the CSRF token once and retries on CSRF_FAILED', async () => {
    setCsrfToken('stale');
    let n = 0;
    const m = mockFetch([
      {
        method: 'POST',
        path: '/api/x',
        handler: () =>
          ++n === 1 ? json(403, { error: { code: 'CSRF_FAILED', message: 'expired', requestId: 'r' } }) : { ok: true },
      },
    ]);
    onCsrfRefresh(async () => {
      setCsrfToken('fresh');
      return true;
    });
    await expect(http.post('/api/x')).resolves.toEqual({ ok: true });
    expect(m.calls.map((c) => c.headers['x-csrf-token'])).toEqual(['stale', 'fresh']);
  });

  it('maps network failures to a friendly ApiError', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      }),
    );
    const err = (await http.get('/api/x').catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe('NETWORK_ERROR');
  });
});
