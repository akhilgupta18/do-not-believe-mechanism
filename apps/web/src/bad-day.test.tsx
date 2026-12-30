/** The buttons for a bad day do what they say, the opposite never happens, and a refusal is shown. And what must not be seen isn't. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';
import { answerPasskeyQuestion } from './lib/passkeys';
import { ApiError } from './lib/api';
import { json, mockFetch, renderWithProviders, session, user, type Route } from './test/utils';

vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(async (o: { optionsJSON: { challenge: string } }) => ({
    id: 'cred',
    for: o.optionsJSON.challenge,
  })),
  startRegistration: vi.fn(),
  browserSupportsWebAuthn: () => true,
}));
afterEach(() => vi.unstubAllGlobals());
const who = (over: Parameters<typeof session>[0] = {}) => ({
  path: '/api/auth/session',
  handler: () => session({ demoMode: false, ...over }),
});
const admin = who();
const security = who({
  user: user({
    id: 'usr_sec',
    email: 'sec@x',
    roles: ['user', 'security_admin'],
    permissions: ['portal:use', 'users:read', 'users:write', 'agents:read', 'apps:read'],
  }),
});
/** Everything else on these pages is empty. */
const rest: Route[] = [
  {
    path: '/api/emergency-access/status',
    handler: () => ({ activeSessions: [], resealRequired: [], currentSessionIsEmergency: false, emergencyApps: [] }),
  },
  { path: /.*/, handler: () => ({ items: [] }) },
];
const open = (route: string, ...r: Route[]) => {
  const m = mockFetch([...r, ...rest]);
  renderWithProviders(<App />, { route });
  return m;
};
const click = async (name: string | RegExp) => userEvent.click(await screen.findByRole('button', { name }));
const inDialog = async (name: string | RegExp) =>
  userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name }));
const refused = () => json(403, { error: { code: 'FORBIDDEN', message: 'Not from here' } });
const person = (over: object = {}) => ({
  path: '/api/users/usr_b',
  handler: () => ({
    id: 'usr_b',
    email: 'bob@x',
    display_name: 'Bob',
    status: 'active',
    mfa_enrolled: true,
    last_login_at: null,
    created_at: '2026-01-01T00:00:00Z',
    idp_id: null,
    failed_logins: 0,
    locked_until: null,
    local_password: true,
    groups: [],
    roles: ['user'],
    devices: [],
    sessions: [],
    passkeys: [],
    risk: [],
    ...over,
  }),
});

describe('the kill switch', () => {
  const agents = (suspended: boolean) => ({
    path: '/api/agents',
    handler: () => ({ items: [], killSwitch: { suspended, reason: null } }),
  });
  it.each([
    [false, 'Kill switch', 'Suspend all agents', { suspended: true }],
    [true, 'Resume agents', 'Resume', { suspended: false }],
  ])('suspended: %s', async (now, button, confirm, body) => {
    const m = open('/admin/agents', admin, agents(now), {
      method: 'POST',
      path: '/api/agents/kill-switch',
      handler: () => ({ ok: true }),
    });
    await click(button);
    await inDialog(confirm);
    await waitFor(() => expect(m.find('POST', '/api/agents/kill-switch').map((c) => c.body)).toEqual([body]));
  });
  it('refused: the question stays, with the reason', async () => {
    open('/admin/agents', admin, agents(false), { method: 'POST', path: '/api/agents/kill-switch', handler: refused });
    await click('Kill switch');
    await inDialog('Suspend all agents');
    expect(await screen.findByText(/Not from here/)).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});
describe('a person', () => {
  it('is disabled, not enabled', async () => {
    const m = open('/admin/users/usr_b', admin, person(), {
      method: 'PATCH',
      path: '/api/users/usr_b',
      handler: () => ({ ok: true }),
    });
    await click('Disable');
    await inDialog(/Disable/);
    await waitFor(() =>
      expect(m.find('PATCH', '/api/users/usr_b').map((c) => c.body)).toEqual([{ status: 'disabled' }]),
    );
  });
  it("who is a super admin is out of a security admin's reach", async () => {
    open('/admin/users/usr_b', security, person({ roles: ['user', 'super_admin'] }));
    expect(await screen.findByText('Only super admins can change another super admin.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Disable' })).toBeNull();
  });
  it("an administrator's sign-in link: says that nobody links it again, and that there may be no other way in", async () => {
    open(
      '/admin/users/usr_b',
      admin,
      person({ roles: ['user', 'auditor'], idp_id: 'idp', local_password: false, mfa_enrolled: false }),
    );
    await click('Remove link');
    expect(await screen.findByRole('dialog')).toHaveTextContent(
      /signed out everywhere at once\. Administrators are never linked by themselves.*no password and no passkey here/,
    );
  });
});
it.each([
  [{ ok: true, checked: 7 }, 'Audit chain verified', 'Audit chain broken'],
  [{ ok: false, checked: 3, brokenAt: 'evt_4' }, 'Audit chain broken', 'Audit chain verified'],
])("the audit log's check says %j as it is", async (answer, yes, no) => {
  open('/admin/audit', admin, { path: '/api/audit/verify', handler: () => answer });
  await click(/Verify integrity/);
  expect(await screen.findByText(yes)).toBeInTheDocument();
  expect(screen.queryByText(no)).toBeNull();
});
it('a risk signal is resolved with its note', async () => {
  const m = open(
    '/admin/risk',
    admin,
    {
      path: '/api/risk-signals',
      handler: () => ({
        items: [
          {
            id: 'risk_1',
            user_id: 'usr_b',
            user_email: 'bob@x',
            device_id: null,
            kind: 'manual',
            severity: 'high',
            description: 'Odd',
            source: 'platform',
            status: 'open',
            created_at: '2026-12-01T00:00:00Z',
          },
        ],
      }),
    },
    { method: 'POST', path: '/api/risk-signals/risk_1/resolve', handler: () => ({ ok: true }) },
  );
  await click(/Resolve/);
  await userEvent.type(within(await screen.findByRole('dialog')).getByRole('textbox'), 'It was me');
  await inDialog('Resolve');
  await waitFor(() =>
    expect(m.find('POST', '/api/risk-signals/risk_1/resolve').map((c) => c.body)).toEqual([{ note: 'It was me' }]),
  );
});
describe('who may see a page', () => {
  const plain = who({ isAdmin: false, user: user({ roles: ['user'], permissions: ['portal:use'] }) });
  it('someone without an administrator role lands in the portal', async () => {
    open('/admin/users', plain, {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'usr_admin', email: 'a@x', displayName: 'A', groups: [], authStrength: 'mfa' },
        device: null,
        guest: null,
        requiredActions: [],
      }),
    });
    await screen.findAllByRole('link', { name: /My apps/ });
    expect(screen.queryByRole('heading', { name: 'Users' })).toBeNull();
  });
  it('an administrator without the permission is told so', async () => {
    open('/admin/settings', security);
    expect(await screen.findByText("You don't have access to this page")).toBeInTheDocument();
  });
  it('demo accounts are only offered in the demo', async () => {
    const page = (demoMode: boolean) =>
      mockFetch([
        { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false, demoMode }) },
        { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
      ]);
    page(false);
    const a = renderWithProviders(<App />, { route: '/login' });
    await screen.findByLabelText('Password');
    expect(screen.queryByText(/demo account/i)).toBeNull();
    a.unmount();
    page(true);
    renderWithProviders(<App />, { route: '/login' });
    expect((await screen.findAllByRole('button', { name: /^Use demo account/ })).length).toBeGreaterThan(0);
  });
});
it('an app that wants a passkey each time gets the answer to its own question; other refusals get none', async () => {
  const e = (code: string, details: object) => new ApiError({ code, message: 'x', details, status: 403 });
  expect(await answerPasskeyQuestion(e('PASSKEY_REQUIRED', { options: { challenge: 'abc' } }))).toEqual({
    id: 'cred',
    for: 'abc',
  });
  expect(await answerPasskeyQuestion(e('PASSKEY_REQUIRED', { setup: true }))).toBeNull();
  expect(await answerPasskeyQuestion(e('ACCESS_DENIED', { options: { challenge: 'abc' } }))).toBeNull();
});
