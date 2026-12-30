import type { ReactElement } from 'react';
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';
import { Providers } from '../Providers';
import type { SessionInfo, SessionUser } from '../lib/types';

export interface MockCall {
  method: string;
  url: string;
  path: string;
  body: unknown;
  headers: Record<string, string>;
  init: RequestInit;
}
type Handler = (call: MockCall) => { status?: number; body?: unknown; headers?: Record<string, string> } | unknown;
export interface Route {
  method?: string;
  path: string | RegExp;
  handler: Handler;
}

export const json = (status: number, body: unknown) => ({ __mock: true, status, body });

/**
 * Install a fetch mock. Handlers return either a plain body (200) or `json(status, body)`.
 * A request without a mock gets a 599: the page then shows an error, but the test only notices if it looks for that.
 */
export function mockFetch(routes: Route[]) {
  const calls: MockCall[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init.method ?? 'GET').toUpperCase();
    const path = url.split('?')[0]!;
    const headers = Object.fromEntries(
      Object.entries((init.headers ?? {}) as Record<string, string>).map(([k, v]) => [k.toLowerCase(), v]),
    );
    const call: MockCall = {
      method,
      url,
      path,
      body: init.body ? JSON.parse(String(init.body)) : undefined,
      headers,
      init,
    };
    calls.push(call);
    const r = routes.find(
      (x) =>
        (x.method ?? 'GET').toUpperCase() === method &&
        (typeof x.path === 'string' ? x.path === path : x.path.test(path)),
    );
    if (!r)
      return new Response(JSON.stringify({ error: { code: 'NO_MOCK', message: `No mock for ${method} ${path}` } }), {
        status: 599,
      });
    const out = r.handler(call) as { __mock?: boolean; status?: number; body?: unknown };
    const status = out && out.__mock ? (out.status ?? 200) : 200;
    const body = out && out.__mock ? out.body : out;
    return new Response(body === undefined ? '' : JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json', 'x-request-id': 'hdr-req' },
    });
  });
  vi.stubGlobal('fetch', fn);
  return {
    fn,
    calls,
    find: (method: string, path: string) => calls.filter((c) => c.method === method && c.path === path),
  };
}

export function user(over: Partial<SessionUser> = {}): SessionUser {
  return {
    id: 'usr_admin',
    email: 'admin@demo.dnb.local',
    displayName: 'Ada Admin',
    roles: ['user', 'super_admin'],
    permissions: ['*'],
    authStrength: 'mfa',
    sessionStartedAt: new Date().toISOString(),
    ...over,
  };
}

export function session(over: Partial<SessionInfo> = {}): SessionInfo {
  return {
    csrfToken: 'csrf-test-token',
    demoMode: true,
    tenant: { id: 't1', name: 'Acme Corp (demo)', slug: 'demo' },
    user: user(),
    mfaPending: false,
    isAdmin: true,
    ...over,
  };
}

export function renderWithProviders(ui: ReactElement, { route = '/' }: { route?: string } = {}) {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <Providers>{ui}</Providers>
    </MemoryRouter>,
  );
}
