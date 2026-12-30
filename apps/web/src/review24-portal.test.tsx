/** Portal and sign-in pages: fixes of the review of 2026-12-24. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { App } from './App';
import { RecoveryFlow } from './components/Recovery';
import { RequestAccessModal } from './components/RequestAccess';
import { http, ApiError } from './lib/api';
import { useApiQuery } from './lib/hooks';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';

vi.mock('./lib/passkeys', async (load) => ({
  ...(await load<typeof import('./lib/passkeys')>()),
  passkeysSupported: () => true,
  signInWithPasskey: async () => undefined,
}));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  sessionStorage.clear();
  document.head.querySelectorAll('style[data-t]').forEach((s) => s.remove());
});

const Where = () => {
  const l = useLocation();
  return <output data-testid="where">{l.pathname + l.search}</output>;
};
const plain = (over = {}) =>
  session({ isAdmin: false, demoMode: false, user: user({ id: 'u', roles: ['user'], permissions: [], ...over }) });
const out = () => session({ user: null, isAdmin: false, demoMode: false });
const me = (over = {}) => ({
  user: { id: 'u', email: 'a@x', displayName: 'Ann', groups: [], authStrength: 'mfa' },
  device: null,
  requiredActions: [],
  ...over,
});
const ok = { outcome: 'ALLOW', code: 'ALLOWED', obligations: {}, reasons: [], remediation: [] };
const appRow = (over = {}) => ({
  id: 'a1',
  name: 'Prod DB',
  description: '',
  icon: '',
  appType: 'database',
  sensitivity: 'high',
  environment: 'production',
  alias: 'db',
  entitled: true,
  status: 'available',
  decision: ok,
  ...over,
});
const base = (over: Record<string, unknown> = {}) => [
  { path: '/api/portal/me', handler: () => over.me ?? me() },
  { path: '/api/portal/apps', handler: () => over.apps ?? { items: [] } },
  { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
  { path: '/api/portal/requests', handler: () => ({ items: [] }) },
  { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
  { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
  { path: '/api/portal/devices/enroll-command', handler: () => ({ linux: 'l', macos: 'm' }) },
];

it('phone width: every link and button in the portal header has a name', async () => {
  const st = document.createElement('style');
  st.dataset.t = '1';
  st.textContent = '.hidden{display:none}';
  document.head.append(st); // what Tailwind does below the sm/md breakpoints
  mockFetch([{ path: '/api/auth/session', handler: () => session() }, ...base()]);
  renderWithProviders(<App />, { route: '/portal' });
  await screen.findByText(/Welcome, Ann/);
  const header = document.querySelector('header')!;
  const nameless = [...within(header).getAllByRole('link'), ...within(header).getAllByRole('button')].filter(
    (e) =>
      !within(header)
        .queryAllByRole(e.tagName === 'A' ? 'link' : 'button', { name: /\S/ })
        .includes(e),
  );
  expect(nameless.map((e) => e.getAttribute('href') ?? e.outerHTML.slice(0, 60))).toEqual([]);
});

it('server away for a moment while a signed-in person opens the portal: they get in once it is back', async () => {
  let n = 0;
  mockFetch([
    {
      path: '/api/auth/session',
      handler: () => (++n === 1 ? json(503, { error: { code: 'INTERNAL', message: 'down' } }) : plain()),
    },
    ...base(),
  ]);
  renderWithProviders(
    <>
      <App />
      <Where />
    </>,
    { route: '/portal' },
  );
  await waitFor(() => expect(n).toBe(1));
  await new Promise((r) => setTimeout(r, 100));
  const seen = screen.getByTestId('where').textContent;
  const form = !!screen.queryByLabelText('Work email');
  expect({ seen, form }).toEqual({ seen: '/portal', form: false });
  fireEvent.click(await screen.findByRole('button', { name: /Retry|Try again/ }));
  await screen.findByText(/Welcome, Ann/);
});

it('recovery, the other signed-in device is the lost one: the waiting page offers a way on', async () => {
  const s = { active: true, emailOk: false, needsDevice: true, deviceOk: false, ready: false };
  mockFetch([
    { path: '/api/auth/session', handler: () => plain() },
    { method: 'POST', path: '/api/auth/recovery/start', handler: () => s },
    { method: 'POST', path: '/api/auth/recovery/code', handler: () => ({ ...s, emailOk: true }) },
    { path: '/api/auth/recovery', handler: () => ({ ...s, emailOk: true }) },
  ]);
  const { container } = renderWithProviders(<RecoveryFlow onDone={() => undefined} onCancel={() => undefined} />);
  await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
  await userEvent.type(await screen.findByLabelText('Code from the email'), '123456');
  await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
  await screen.findByText(/still signed in on another device/);
  expect(screen.getByText(/Is that the device you lost\?/)).toBeInTheDocument();
  expect(container.querySelectorAll('button').length).toBeGreaterThan(0);
});

describe('dnb connect / deep links and a second factor', () => {
  const need = (code: string, outcome: string) => ({
    outcome,
    code,
    obligations: {},
    reasons: ['Needs more.'],
    remediation: [],
  });
  it('the dnb connect link survives "Verify with a passkey"', async () => {
    let strong = false;
    const ch = 'A'.repeat(43);
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => plain({ authStrength: strong ? 'phishing_resistant' : 'mfa' }) },
      ...base({ apps: { items: [appRow()] } }),
      {
        method: 'POST',
        path: '/api/portal/apps/a1/access',
        handler: (c) => {
          const connect = (c.body as { connect?: string }).connect;
          if (!strong) {
            strong = true;
            return json(403, {
              error: { code: 'MFA_REQUIRED', message: 'x', details: need('STEP_UP_REQUIRED', 'REQUIRE_STEP_UP') },
            });
          }
          return {
            decision: ok,
            launch: connect
              ? { kind: 'database', step: 'code', code: 'CODE1-CODE2', expiresInSeconds: 300, localPort: 1, usage: 'u' }
              : { kind: 'database', step: 'start', localPort: 1, usage: 'u', command: 'dnb connect db' },
          };
        },
      },
    ]);
    renderWithProviders(<App />, { route: `/portal?launch=db&connect=${ch}` });
    await userEvent.click(await screen.findByRole('button', { name: 'I just ran dnb connect' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Verify with a passkey' }));
    await waitFor(() => expect(m.find('POST', '/api/portal/apps/a1/access')).toHaveLength(2));
    expect(m.find('POST', '/api/portal/apps/a1/access')[1]!.body).toEqual({ action: 'connect', connect: ch });
  });
  it('a deep link into a web app survives "Verify with MFA"', async () => {
    let live = true;
    mockFetch([
      { path: '/api/auth/session', handler: () => (live ? plain({ authStrength: 'password' }) : out()) },
      ...base({ apps: { items: [appRow({ appType: 'web', alias: 'wiki' })] } }),
      {
        method: 'POST',
        path: '/api/auth/logout',
        handler: () => {
          live = false;
          return {};
        },
      },
      {
        method: 'POST',
        path: '/api/portal/apps/a1/access',
        handler: () =>
          json(403, { error: { code: 'MFA_REQUIRED', message: 'x', details: need('MFA_REQUIRED', 'REQUIRE_MFA') } }),
      },
    ]);
    renderWithProviders(
      <>
        <App />
        <Where />
      </>,
      { route: '/portal?launch=wiki&next=%2Fpages%2F42' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Verify with MFA' }));
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/login'));
    expect(decodeURIComponent(decodeURIComponent(screen.getByTestId('where').textContent!))).toContain('/pages/42');
  });
});

it('My device: a failed list is not shown as "No devices yet"', async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => plain() },
    ...base(),
    { path: '/api/portal/devices', handler: () => json(503, { error: { code: 'INTERNAL', message: 'List is down' } }) },
  ]);
  renderWithProviders(<App />, { route: '/portal/device' });
  await screen.findByText('Your devices');
  await new Promise((r) => setTimeout(r, 200));
  expect({ says: !!screen.queryByText('No devices yet'), error: !!screen.queryByText('List is down') }).toEqual({
    says: false,
    error: true,
  });
});

it('after linking the browser to the device, the header no longer says "Device not registered"', async () => {
  let bound = false;
  sessionStorage.setItem('dnb_device_claim', 'dnbcl_abcdefghijklmnop');
  mockFetch([
    { path: '/api/auth/session', handler: () => plain() },
    {
      path: '/api/portal/me',
      handler: () =>
        me(
          bound
            ? {
                device: {
                  id: 'd',
                  name: 'MacBook',
                  osType: 'macos',
                  osVersion: '26',
                  managed: true,
                  posture: 'healthy',
                  failedChecks: [],
                  lastCheckinAt: null,
                  checks: [],
                },
              }
            : {},
        ),
    },
    ...base(),
    { path: '/api/portal/devices', handler: () => ({ items: [] }) },
    {
      method: 'POST',
      path: '/api/portal/devices/claim',
      handler: () => {
        bound = true;
        return { device: { name: 'MacBook' } };
      },
    },
  ]);
  renderWithProviders(<App />, { route: '/portal/device/claim' });
  await screen.findByText(/now belongs to "MacBook"/);
  await new Promise((r) => setTimeout(r, 100));
  const header = !!screen.queryByText('Device not registered');
  await userEvent.click(screen.getByRole('link', { name: 'My device' }));
  await screen.findByText('Your devices');
  await new Promise((r) => setTimeout(r, 100));
  expect({ header, page: !!screen.queryByText("This device isn't registered") }).toEqual({
    header: false,
    page: false,
  });
});

it('polling on a slow network still shows data', async () => {
  vi.stubGlobal('fetch', async () => {
    await new Promise((r) => setTimeout(r, 120));
    return new Response('{"n":1}', { status: 200 });
  });
  const { result, unmount } = renderHook(() => useApiQuery<{ n: number }>('/api/x', undefined, { pollMs: 50 }));
  await act(async () => {
    await new Promise((r) => setTimeout(r, 1000));
  });
  const got = result.current.data?.n;
  unmount();
  expect(got).toBe(1);
});

it('two tabs at the code step: the one left behind goes on once the other has signed in', async () => {
  let done = false;
  mockFetch([
    {
      path: '/api/auth/session',
      handler: () =>
        done ? { ...plain(), csrfToken: 'new' } : { ...plain({ authStrength: 'password' }), mfaPending: true },
    },
    ...base(),
    {
      method: 'POST',
      path: '/api/auth/mfa',
      handler: (c) =>
        c.headers['x-csrf-token'] !== 'new'
          ? json(403, { error: { code: 'CSRF_FAILED', message: 'x' } })
          : json(401, { error: { code: 'UNAUTHENTICATED', message: 'Your sign-in expired. Please start again.' } }),
    },
  ]);
  renderWithProviders(
    <>
      <App />
      <Where />
    </>,
    { route: '/login' },
  );
  await screen.findByLabelText('Authentication code');
  done = true; // finished in the other tab
  await userEvent.type(screen.getByLabelText('Authentication code'), '123456');
  await userEvent.click(screen.getByRole('button', { name: 'Verify' }));
  await new Promise((r) => setTimeout(r, 200));
  expect({ where: screen.getByTestId('where').textContent, expired: !!screen.queryByText(/sign-in expired/) }).toEqual({
    where: '/portal',
    expired: false,
  });
});

const security = (enrolledAfter: () => boolean, over: object[] = []) => [
  { path: '/api/auth/session', handler: () => plain({ authStrength: 'password' }) },
  ...base(),
  { path: '/api/auth/passkeys', handler: () => ({ items: [], reauthMinutes: 30 }) },
  {
    path: '/api/auth/mfa/status',
    handler: () => ({ enrolled: enrolledAfter(), available: true, needsSetupLink: false }),
  },
  ...over,
];
it('after the authenticator app is set up, the page no longer asks to set it up', async () => {
  let on = false;
  mockFetch(
    security(
      () => on,
      [
        { path: '/api/auth/sso-link', handler: () => ({ linked: null, providers: [] }) },
        {
          method: 'POST',
          path: '/api/auth/mfa/enroll',
          handler: () => ({
            secret: 'ABCD',
            otpauthUri: 'otpauth://x',
            issuer: 'i',
            account: 'a',
            expiresInSeconds: 600,
          }),
        },
        {
          method: 'POST',
          path: '/api/auth/mfa/enroll/verify',
          handler: () => {
            on = true;
            return { otherSessionsSignedOut: 0 };
          },
        },
      ],
    ) as never,
  );
  renderWithProviders(<App />, { route: '/portal/security?welcome=1' });
  await userEvent.click(await screen.findByRole('button', { name: 'Set up authenticator app' }));
  await userEvent.type(await screen.findByLabelText('Code from the app'), '123456');
  await userEvent.click(screen.getByRole('button', { name: 'Confirm' }));
  await screen.findByRole('button', { name: 'Replace' });
  expect({
    passkeys: !!screen.queryByText('Set up your authenticator app first'),
    welcome: !!screen.queryByText(/One last step: secure your account/),
  }).toEqual({ passkeys: false, welcome: false });
});
it('linking single sign-on without any second factor: not sent to sign in again and again', async () => {
  mockFetch(
    security(
      () => false,
      [
        { path: '/api/auth/sso-link', handler: () => ({ linked: null, providers: [{ id: 'o', name: 'Okta' }] }) },
        {
          method: 'POST',
          path: '/api/auth/sso-link',
          handler: () => json(403, { error: { code: 'REAUTH_REQUIRED', message: 'x' } }),
        },
      ],
    ) as never,
  );
  renderWithProviders(<App />, { route: '/portal/security' });
  await userEvent.click(await screen.findByRole('button', { name: 'Link to Okta' }));
  await new Promise((r) => setTimeout(r, 100));
  expect(screen.queryByRole('button', { name: 'Sign in again' })).toBeNull();
});

it('a connection that breaks off in the middle of the answer is a network error too', async () => {
  vi.stubGlobal('fetch', async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    text: async () => {
      throw new TypeError('network error');
    },
  }));
  const e = await http.get('/api/x').catch((x: unknown) => x);
  expect(e).toBeInstanceOf(ApiError);
});

it('a mistyped address of another organization can be corrected', async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => ({ ...out(), tenant: null }) },
    {
      path: '/api/auth/providers',
      handler: (c) =>
        c.url.includes('email=')
          ? { local: false, organization: { name: 'Other Corp', slug: 'o' }, providers: [] }
          : { local: false, providers: [], organizationRequired: true },
    },
  ]);
  renderWithProviders(<App />, { route: '/login' });
  await userEvent.type(await screen.findByLabelText('Work email'), 'ann@typo.example');
  await userEvent.tab();
  await userEvent.click(await screen.findByRole('button', { name: /Use another email address/ }));
  expect(await screen.findByLabelText('Work email')).toHaveValue('');
  expect(screen.queryByText('Password sign-in is disabled')).toBeNull();
});

it('"Read-only is enough" is not offered where the server always refuses it (SSH, databases)', async () => {
  mockFetch([{ path: '/api/auth/session', handler: () => plain() }]);
  renderWithProviders(
    <RequestAccessModal
      app={appRow({ entitled: false, requests: { maxMinutes: 480 }, request: null }) as never}
      onClose={() => undefined}
      onDone={() => undefined}
    />,
  );
  await screen.findByRole('dialog');
  expect(screen.queryByLabelText(/Read-only is enough/)).toBeNull();
});

it('AI agents: apps that could not be loaded are not "You have no apps"', async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => plain() },
    { path: '/api/portal/apps', handler: () => json(503, { error: { code: 'INTERNAL', message: 'Apps are down' } }) },
    ...base(),
    {
      path: '/api/portal/agents',
      handler: () => ({ agents: [{ id: 'g', name: 'Bot', description: '', kind: 'x' }], delegations: [] }),
    },
  ]);
  renderWithProviders(<App />, { route: '/portal/agents' });
  await screen.findByLabelText(/^Agent/);
  await new Promise((r) => setTimeout(r, 100));
  expect({
    none: !!screen.queryByText('You have no apps to delegate.'),
    error: !!screen.queryByText('Apps are down'),
  }).toEqual({ none: false, error: true });
});

it('a failed single sign-on keeps the page the person was going to', async () => {
  sessionStorage.setItem('dnb_next', '/portal?launch=wiki');
  let inn = false; // remembered on the way to the provider
  mockFetch([
    { path: '/api/auth/session', handler: () => (inn ? plain() : out()) },
    ...base(),
    { path: '/api/portal/devices', handler: () => ({ items: [] }) },
    {
      method: 'POST',
      path: '/api/auth/login',
      handler: () => {
        inn = true;
        return { mfaRequired: false };
      },
    },
  ]);
  const seen: string[] = [];
  const Spy = () => {
    const l = useLocation();
    seen.push(l.pathname + l.search);
    return null;
  };
  renderWithProviders(
    <>
      <Routes>
        <Route path="*" element={<App />} />
      </Routes>
      <Spy />
    </>,
    { route: '/login?error=sso_failed' },
  );
  await userEvent.type(await screen.findByLabelText('Work email'), 'a@x.test');
  await userEvent.type(screen.getByLabelText('Password'), 'pw');
  await userEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  await waitFor(() => expect(seen.some((s) => s.startsWith('/portal'))).toBe(true));
  expect(seen).toContain('/portal?launch=wiki');
});

it("a fresh sign-in that was asked for reaches the company's sign-in, too", async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => out() },
    {
      path: '/api/auth/providers',
      handler: () => ({ local: false, providers: [{ id: 'o', name: 'Okta', startUrl: '/api/auth/oidc/o/start' }] }),
    },
  ]);
  renderWithProviders(<App />, { route: '/login?fresh=1&next=%2Fportal' });
  expect(await screen.findByRole('link', { name: /Continue with Okta/ })).toHaveAttribute(
    'href',
    '/api/auth/oidc/o/start?fresh=1',
  );
});
it('after a sign-out, the next visit to a page leads to the sign-in for that page, not to the earlier target', async () => {
  let live = true;
  mockFetch([
    { path: '/api/auth/session', handler: () => (live ? plain() : out()) },
    ...base({ apps: { items: [appRow({ appType: 'web', alias: 'wiki' })] } }),
    {
      method: 'POST',
      path: '/api/auth/logout',
      handler: () => {
        live = false;
        return {};
      },
    },
    {
      method: 'POST',
      path: '/api/portal/apps/a1/access',
      handler: () =>
        json(403, {
          error: {
            code: 'ACCESS_DENIED',
            message: 'x',
            details: {
              outcome: 'REQUIRE_MFA',
              code: 'SESSION_TOO_OLD',
              obligations: {},
              reasons: ['Old.'],
              remediation: [],
            },
          },
        }),
    },
  ]);
  const Go = () => {
    const nav = useNavigate();
    return (
      <button type="button" onClick={() => void nav('/portal/security')}>
        elsewhere
      </button>
    );
  };
  renderWithProviders(
    <>
      <App />
      <Go />
      <Where />
    </>,
    { route: '/portal?launch=wiki' },
  );
  await userEvent.click(await screen.findByRole('button', { name: 'Sign in again' }));
  await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/login?next='));
  expect(screen.getByTestId('where').textContent).toContain('launch');
  await userEvent.click(screen.getByRole('button', { name: 'elsewhere' }));
  await waitFor(() =>
    expect(decodeURIComponent(screen.getByTestId('where').textContent!)).toBe('/login?next=/portal/security'),
  );
});
it('a code for dnb connect that ran out says so', async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => plain() },
    ...base({ apps: { items: [appRow()] } }),
    {
      method: 'POST',
      path: '/api/portal/apps/a1/access',
      handler: () => ({
        decision: ok,
        launch: { kind: 'database', step: 'code', code: 'CODE1-CODE2', expiresInSeconds: 1, localPort: 1, usage: 'u' },
      }),
    },
  ]);
  renderWithProviders(<App />, { route: `/portal?launch=db&connect=${'A'.repeat(43)}` });
  await userEvent.click(await screen.findByRole('button', { name: 'I just ran dnb connect' }));
  await screen.findByText(/expires in 0:0/);
  expect(await screen.findByText(/This code has expired/, undefined, { timeout: 3000 })).toBeInTheDocument();
});
