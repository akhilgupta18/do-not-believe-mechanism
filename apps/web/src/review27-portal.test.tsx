import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';
import { watchMfaSetupLinks } from './lib/mfaSetup';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';

afterEach(() => vi.unstubAllGlobals());
const none = { user: null, isAdmin: false, demoMode: false } as never;
const dec = (over = {}) => ({
  outcome: 'ALLOW',
  code: 'ALLOWED',
  reasons: [],
  remediation: [],
  obligations: {},
  ...over,
});
const pgApp = {
  id: 'a1',
  name: 'Orders DB',
  description: '',
  icon: '',
  appType: 'database',
  sensitivity: 'high',
  environment: 'prod',
  alias: 'orders',
  entitled: true,
  status: 'available',
  decision: dec(),
  browser: { kind: 'postgres', recorded: false, watched: false, database: 'shop' },
};
const portal = (apps: unknown[], strength = 'mfa') => [
  {
    path: '/api/auth/session',
    handler: () =>
      session({
        demoMode: false,
        isAdmin: false,
        user: user({ roles: ['user'], permissions: ['portal:use'], authStrength: strength as never }),
      }),
  },
  {
    path: '/api/portal/me',
    handler: () => ({
      user: { id: 'usr_admin', email: 'g@x.test', displayName: 'G X', groups: [], authStrength: strength },
      device: null,
      guest: null,
      requiredActions: [],
    }),
  },
  { path: '/api/portal/apps', handler: () => ({ items: apps }) },
  { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
  { path: '/api/portal/requests', handler: () => ({ items: [] }) },
  { path: '/api/portal/guests', handler: () => ({ items: [] }) },
  { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
  { path: '/api/portal/agent-approvals', handler: () => ({ items: [] }) },
];

describe('the portal and the sign-in page, for people who are easily forgotten', () => {
  it('passwords off: a guest finds a way to use the passkey', async () => {
    vi.stubGlobal('PublicKeyCredential', function () {});
    mockFetch([
      { path: '/api/auth/session', handler: () => session(none) },
      {
        path: '/api/auth/providers',
        handler: () => ({
          local: false,
          organization: { name: 'Acme', slug: 'acme' },
          providers: [{ id: 'p', name: 'Okta', kind: 'oidc', startUrl: '/api/auth/oidc/p/start' }],
        }),
      },
    ]);
    renderWithProviders(<App />, { route: '/login' });
    await screen.findByText('Continue with Okta');
    expect(screen.getByRole('button', { name: /passkey/i })).toBeInTheDocument();
  });
  it('with passwords the button is there', async () => {
    vi.stubGlobal('PublicKeyCredential', function () {});
    mockFetch([
      { path: '/api/auth/session', handler: () => session(none) },
      {
        path: '/api/auth/providers',
        handler: () => ({
          local: true,
          organization: { name: 'Acme', slug: 'acme' },
          providers: [{ id: 'p', name: 'Okta', kind: 'oidc', startUrl: '/api/auth/oidc/p/start' }],
        }),
      },
    ]);
    renderWithProviders(<App />, { route: '/login' });
    await screen.findByText('Continue with Okta');
    expect(screen.getByRole('button', { name: /passkey/i })).toBeInTheDocument();
  });
  it('no passkey yet: the dialog offers to add one', async () => {
    mockFetch([
      ...portal([pgApp]),
      {
        method: 'POST',
        path: '/api/portal/apps/a1/access',
        handler: () =>
          json(403, {
            error: {
              code: 'PASSKEY_REQUIRED',
              message:
                'Orders DB asks for a passkey each time it is opened, and you have none yet. Add one under Security.',
              details: { setup: true },
            },
          }),
      },
    ]);
    renderWithProviders(<App />, { route: '/portal' });
    await userEvent.click(await screen.findByRole('button', { name: /Open Orders DB/ }));
    await screen.findByText(/you have none yet/);
    expect(screen.getByRole('link', { name: 'Add a passkey' })).toBeInTheDocument();
  });
  it('the database field can be emptied', async () => {
    mockFetch(portal([pgApp]));
    renderWithProviders(<App />, { route: '/portal/console/a1' });
    const f = await screen.findByLabelText('Database');
    await userEvent.clear(f);
    expect(f).toHaveValue('');
    await userEvent.type(f, 'reports');
    expect(f).toHaveValue('reports');
  });
  for (const p of ['/accept-invite', '/reset-password', '/guest'])
    it(`a new link pasted into the open page ${p} is taken`, () => {
      const reload = vi.fn();
      vi.stubGlobal('location', {
        pathname: p,
        search: '',
        hash: '#token=abcdefabcdefabcdefabcdef',
        origin: 'http://localhost',
        reload,
      });
      watchMfaSetupLinks();
      fireEvent(window, new Event('hashchange'));
      expect(reload).toHaveBeenCalled();
      vi.unstubAllGlobals();
    });
  it('a restricted guest is not told to install the agent', async () => {
    const r = portal([]);
    r[1] = {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'g', email: 'g@x.test', displayName: 'G X', groups: [], authStrength: 'mfa' },
        device: null,
        guest: { until: '2027-02-01T00:00:00Z', restricted: true },
        requiredActions: [],
      }),
    } as never;
    mockFetch([
      ...r,
      { path: '/api/portal/devices', handler: () => ({ items: [] }) },
      { path: '/api/portal/devices/enroll-command', handler: () => ({ linux: 'curl x', macos: 'curl y' }) },
    ]);
    renderWithProviders(<App />, { route: '/portal/device' });
    await screen.findByText('Your devices');
    await screen.findByText("This device isn't registered");
    expect(screen.queryByText('Install the device agent')).toBeNull();
  });
  it('a guest who stopped half-way is led to the passkey, not signed out', async () => {
    const half = portal([{ ...pgApp, status: 'action_required' }], 'none');
    half[1] = {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'g', email: 'g@x.test', displayName: 'G X', groups: [], authStrength: 'none' },
        verifyWith: 'setup',
        device: null,
        guest: { until: '2027-02-01T00:00:00Z', restricted: true },
        requiredActions: [],
      }),
    } as never;
    const c = mockFetch([
      ...half,
      { method: 'POST', path: '/api/auth/logout', handler: () => ({ ok: true }) },
      {
        method: 'POST',
        path: '/api/portal/apps/a1/access',
        handler: () =>
          json(403, {
            error: {
              code: 'MFA_REQUIRED',
              message: 'MFA',
              details: dec({ outcome: 'REQUIRE_MFA', code: 'MFA_REQUIRED', reasons: ['Needs MFA'] }),
            },
          }),
      },
    ]);
    renderWithProviders(<App />, { route: '/portal' });
    await userEvent.click(await screen.findByRole('button', { name: /Open Orders DB/ }));
    await screen.findByText('Needs MFA');
    expect(screen.queryByRole('button', { name: 'Verify with MFA' })).toBeNull();
    expect(screen.getByRole('link', { name: 'Add your passkey' })).toHaveAttribute('href', '/portal/security');
    expect(c.find('POST', '/api/auth/logout')).toEqual([]);
  });
});
