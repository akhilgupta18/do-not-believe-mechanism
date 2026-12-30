/** The console's part of the review of 2026-12-30: each of these went wrong before. */
import { afterEach, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Link, MemoryRouter, Route, Routes, useLocation, useParams } from 'react-router-dom';
import { App } from './App';
import { AuditStreaming } from './components/AuditStreaming';
import { EditIdpModal } from './components/EditIdpModal';
import { AlertsCard, EmailCard } from './components/EmailCard';
import { EmergencyBanner } from './components/EmergencyBanner';
import { SignInCard } from './components/SignInCard';
import AppDetailPage from './pages/admin/AppDetail';
import AppWizardPage from './pages/admin/AppWizard';
import ApprovalsPage from './pages/admin/Approvals';
import RiskPage from './pages/admin/Risk';
import SettingsPage from './pages/admin/Settings';
import { Providers } from './Providers';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';

afterEach(() => vi.unstubAllGlobals());
const S = { path: '/api/auth/session', handler: () => session() };
const auth = S;
const conflict = () =>
  json(409, {
    error: {
      code: 'CONFLICT',
      message: 'Someone else changed this meanwhile.',
      details: { reason: 'CHANGED_MEANWHILE' },
    },
  });
/** As App.tsx renders it. */
const OneApp = () => <AppDetailPage key={useParams().id} />;
const Here = () => {
  const l = useLocation();
  return <p data-testid="here">{l.pathname + l.search + l.hash}</p>;
};
const none = { user: null, isAdmin: false, demoMode: false } as never;
const dec = { outcome: 'ALLOW', code: 'ALLOWED', reasons: [], remediation: [], obligations: {} };
const portal = (over: { apps?: unknown[]; guest?: unknown; strength?: () => string; extra?: unknown[] } = {}) => [
  ...((over.extra ?? []) as never[]),
  {
    path: '/api/auth/session',
    handler: () =>
      session({
        demoMode: false,
        isAdmin: false,
        user: user({
          roles: ['user'],
          permissions: ['portal:use'],
          authStrength: (over.strength?.() ?? 'mfa') as never,
        }),
      }),
  },
  {
    path: '/api/portal/me',
    handler: () => ({
      user: { id: 'usr_admin', email: 'g@x.test', displayName: 'G X', groups: [], authStrength: 'mfa' },
      device: null,
      guest: over.guest ?? null,
      requiredActions: [],
    }),
  },
  { path: '/api/portal/apps', handler: () => ({ items: over.apps ?? [] }) },
  { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
  { path: '/api/portal/requests', handler: () => ({ items: [] }) },
  { path: '/api/portal/guests', handler: () => ({ items: [] }) },
  { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
  { path: '/api/portal/agent-approvals', handler: () => ({ items: [] }) },
  {
    path: '/api/portal/agents',
    handler: () => ({ agents: [{ id: 'g', name: 'Bot', description: '', kind: 'x' }], delegations: [] }),
  },
];

it('sign-in: a failed lookup of the organization is said, not taken for "password only"', async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => session(none) },
    {
      path: '/api/auth/providers',
      handler: (c: { url: string }) =>
        new URL(c.url, 'http://console.test').searchParams.get('email') === 'a@acme.com'
          ? json(429, { error: { code: 'RATE_LIMITED', message: 'Too many lookups.' } })
          : { local: false, providers: [], organizationRequired: true },
    },
  ] as never);
  renderWithProviders(<App />, { route: '/login' });
  const u = userEvent.setup();
  await u.type(await screen.findByLabelText('Work email'), 'a@acme.com');
  await u.tab();
  expect(await screen.findByText(/could not be loaded/)).toBeInTheDocument();
  expect(screen.getByText(/Single sign-on buttons may be missing/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /try again/i })).toBeInTheDocument();
});

it("a device link that got no answer can be sent again; a used one can't", async () => {
  sessionStorage.setItem('dnb_device_claim', 'dnbcl_abcdefghijklmnopqrstuvwxyz');
  let there = false;
  const m = mockFetch(
    portal({
      extra: [
        {
          method: 'POST',
          path: '/api/portal/devices/claim',
          handler: () => {
            if (!there) throw new TypeError('fetch failed');
            return json(404, { error: { code: 'NOT_FOUND', message: 'This device link is invalid.' } });
          },
        },
      ],
    }) as never,
  );
  renderWithProviders(<App />, { route: '/portal/device/claim' });
  await screen.findByText(/Could not reach the server/, {}, { timeout: 5000 });
  there = true;
  await userEvent.setup().click(screen.getByRole('button', { name: /try again|retry/i }));
  await screen.findByText(/This device link is invalid/);
  expect(m.find('POST', '/api/portal/devices/claim').map((c) => c.body)).toEqual(
    Array(2).fill({ token: 'dnbcl_abcdefghijklmnopqrstuvwxyz' }),
  );
  expect(screen.queryByRole('button', { name: /try again|retry/i })).toBeNull();
});

it('a tile says to screen readers what is missing', async () => {
  mockFetch(
    portal({
      apps: [
        {
          id: 'a',
          name: 'Pay',
          description: 'd',
          icon: '',
          appType: 'web',
          sensitivity: 'high',
          environment: 'p',
          alias: 'pay',
          entitled: true,
          status: 'action_required',
          requests: null,
          request: null,
          decision: {
            ...dec,
            code: 'MFA_REQUIRED',
            outcome: 'REQUIRE_MFA',
            reasons: ['This app requires multi-factor authentication.'],
          },
        },
      ],
    }) as never,
  );
  renderWithProviders(<App />, { route: '/portal' });
  const b = await screen.findByRole('button', { name: /Open Pay/ });
  expect(b).toHaveAccessibleDescription(/requires multi-factor authentication/);
});

it('without apps to ask for, nobody is sent to a switch that shows nothing', async () => {
  mockFetch(portal() as never);
  renderWithProviders(<App />, { route: '/portal' });
  await screen.findByText('No apps assigned to you yet');
  expect(screen.getByText(/ask your IT team/)).toBeInTheDocument();
});

it('a stronger sign-in in another tab counts here, too', async () => {
  let s = 'password';
  mockFetch(portal({ strength: () => s }) as never);
  renderWithProviders(<App />, { route: '/portal/agents' });
  const g = await screen.findByRole('button', { name: 'Grant' }, { timeout: 5000 });
  s = 'mfa';
  await act(async () => {
    fireEvent.focus(window);
    await new Promise((r) => setTimeout(r, 300));
  });
  await waitFor(() => expect(g).toBeEnabled());
  expect(screen.queryByText('Sign in with MFA first')).toBeNull();
});

it('another page begins at its top', async () => {
  const sc = vi.fn();
  vi.stubGlobal('scrollTo', sc);
  window.scrollTo = sc as never;
  mockFetch(portal() as never);
  renderWithProviders(<App />, { route: '/portal' });
  await userEvent.setup().click(await screen.findByRole('link', { name: /AI agents/ }));
  await screen.findByRole('heading', { name: 'AI agents' }, { timeout: 5000 });
  expect(sc).toHaveBeenCalledWith(0, 0);
});

it('guests are not offered AI agents', async () => {
  mockFetch(
    portal({
      guest: { until: '2027-01-01', restricted: true },
      extra: [{ path: '/api/portal/agents', handler: () => ({ agents: [], delegations: [] }) }],
    }) as never,
  );
  renderWithProviders(<App />, { route: '/portal/agents' });
  await screen.findByText('No agents available', {}, { timeout: 5000 });
  expect(screen.getByText(/Guests can't lend/)).toBeInTheDocument();
  expect(screen.queryByRole('link', { name: /AI agents/ })).toBeNull();
});

it('an accepted invitation leads to the sign-in of that organization', async () => {
  const asked: string[] = [];
  mockFetch([
    { path: '/api/auth/session', handler: () => session({ ...(none as object), tenant: null } as never) },
    {
      path: '/api/auth/providers',
      handler: (c: unknown) => (
        asked.push(JSON.stringify(c).includes('acme') ? 'acme' : ''),
        { local: false, providers: [], organizationRequired: true }
      ),
    },
    {
      method: 'POST',
      path: '/api/auth/accept-invite',
      handler: () => ({ ok: true, ssoRequired: true, organization: 'acme' }),
    },
  ] as never);
  renderWithProviders(<App />, { route: '/accept-invite?token=abcdefghijklmnopqrstuvwxyz' });
  const u = userEvent.setup();
  await u.type(await screen.findByLabelText(/^Password/), 'a long passphrase 1');
  await u.type(screen.getByLabelText(/Confirm/), 'a long passphrase 1');
  await u.click(screen.getByRole('button', { name: 'Create account' }));
  await screen.findByText('Your account is ready');
  await waitFor(() => expect(asked).toContain('acme'));
});

it('app wizard: a template that the new type does not offer has to be chosen again', async () => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    {
      path: '/api/users',
      handler: () => ({
        items: [{ id: 'usr_admin', email: 'a@x.y', display_name: 'Ada', status: 'active' }],
        total: 1,
      }),
    },
    {
      path: '/api/connector-groups',
      handler: () => ({
        items: [{ id: 'cg', name: 'HQ', location: 'F', connectors: [], app_count: 0, health: 'healthy' }],
      }),
    },
    { path: '/api/groups', handler: () => ({ items: [{ id: 'g1', name: 'Auditors', member_count: 2 }] }) },
    { path: '/api/apps', handler: () => ({ items: [], guardrails: null }) },
    { method: 'POST', path: '/api/apps', handler: () => ({ id: 'app_1' }) },
    { method: 'POST', path: '/api/policies', handler: () => ({ id: 'pol_1' }) },
    { method: 'POST', path: '/api/apps/app_1/publish', handler: () => ({ ok: true }) },
  ]);
  renderWithProviders(<AppWizardPage />);
  const u = userEvent.setup();
  const next = () => u.click(screen.getByRole('button', { name: /Continue|Skip test/ }));
  await screen.findByRole('heading', { name: 'Choose type' });
  await u.click(screen.getByRole('radio', { name: /Web app/ }));
  await u.type(screen.getByLabelText(/Application name/), 'Ledger');
  await next();
  await u.type(screen.getByLabelText(/Internal hostname/), 'ledger.corp');
  await next();
  await next();
  await u.click(screen.getAllByRole('radio')[0]!);
  await next();
  await u.click(await screen.findByRole('radio', { name: /HQ/ }));
  await next();
  await u.click(await screen.findByRole('checkbox', { name: /Auditors/ }));
  await u.click(screen.getByRole('radio', { name: /Read-only access/ }));
  await next();
  await next();
  await screen.findByRole('heading', { name: 'Review & publish' });
  for (let i = 0; i < 7; i++) await u.click(screen.getByRole('button', { name: /Back/ }));
  await u.click(screen.getByRole('radio', { name: /^Database/ }));
  for (let i = 0; i < 5; i++) await next();
  expect(screen.getAllByRole('radio').filter((r) => (r as HTMLInputElement).checked)).toEqual([]);
  await next();
  expect(await screen.findByText('Pick an access template.')).toBeInTheDocument(); // never another one in its place
  await u.click(screen.getByRole('radio', { name: /Standard workforce access/ }));
  await next();
  await next();
  await screen.findByRole('heading', { name: 'Review & publish' });
  expect(screen.getByText(/Auditors ·/)).toHaveTextContent('Auditors · Standard workforce access');
  await u.click(screen.getByRole('button', { name: 'Publish' }));
  await waitFor(() => expect(m.find('POST', '/api/policies')).toHaveLength(1));
  expect(m.find('POST', '/api/policies')[0]!.body).toMatchObject({
    description: expect.stringMatching(/^Standard workforce/),
  });
}, 60_000);

it('nothing of one app stays on the page of the next', async () => {
  const app = (id: string) => ({
    id,
    name: `App ${id}`,
    description: '',
    app_type: 'web',
    environment: 'production',
    protocol: 'https',
    internal_host: id,
    internal_port: 443,
    public_alias: id,
    sensitivity: 'low',
    status: 'draft',
    health_status: 'unknown',
    connectors: [],
    policies: [],
    pendingPolicyRequests: [],
    guardrail: null,
    canEdit: true,
    connectorHealthy: true,
    launchUrl: null,
    secret_version: 1,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    sign_in_paths: [],
  });
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/apps/a', handler: () => app('a') },
    { path: '/api/apps/b', handler: () => app('b') },
    {
      method: 'POST',
      path: '/api/apps/a/test-connectivity',
      handler: () => ({ ok: true, message: 'Connector reached a:443' }),
    },
  ]);
  render(
    <MemoryRouter initialEntries={['/admin/apps/a']}>
      <Providers>
        <Link to="/admin/apps/b">banner</Link>
        <Routes>
          <Route path="/admin/apps/:id" element={<OneApp />} />
        </Routes>
      </Providers>
    </MemoryRouter>,
  );
  const u = userEvent.setup();
  await u.click(await screen.findByRole('button', { name: /Test connectivity/ }));
  await screen.findByText('Connector reached a:443');
  await u.click(screen.getByText('banner'));
  await screen.findByRole('heading', { name: /App b/ });
  expect(!!screen.queryByText('Connector reached a:443')).toBe(false);
}, 30000);

it('an approval that was decided already closes its dialog', async () => {
  let gone = false;
  const x = {
    id: 'apr_1',
    status: 'pending',
    summary: 'Delete the policy "P"',
    changes: [],
    superOnly: false,
    requestedBy: 'b@x.y',
    sourceIp: null,
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 1e8).toISOString(),
    decidedBy: null,
    decidedAt: null,
    note: null,
    mine: false,
    canDecide: true,
  };
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/approvals', handler: () => ({ items: gone ? [] : [x], truncated: false }) },
    {
      method: 'POST',
      path: '/api/approvals/apr_1/approve',
      handler: () => {
        gone = true;
        return json(409, { error: { code: 'CONFLICT', message: 'Approved, but the change could not be made: x' } });
      },
    },
  ]);
  renderWithProviders(<ApprovalsPage />);
  const u = userEvent.setup();
  await u.click(await screen.findByRole('button', { name: 'Approve' }));
  const d = await screen.findByRole('dialog');
  await u.click(within(d).getByRole('button', { name: 'Approve' }));
  await waitFor(() => expect(m.find('POST', '/api/approvals/apr_1/approve')).toHaveLength(1));
  await screen.findByText('Nothing waiting');
  await new Promise((r) => setTimeout(r, 300));
  expect(screen.queryByRole('dialog')).toBeNull();
}, 30000);

it('a risk signal can be raised for a guest, too', async () => {
  mockFetch([
    auth,
    { path: '/api/risk-signals', handler: () => ({ items: [] }) },
    {
      path: '/api/users',
      handler: () => ({
        items: [
          { id: 'usr_g', email: 'g@p.test', display_name: 'Gina Guest', guest: true },
          { id: 'usr_s', email: 's@c.test', display_name: 'Sam', guest: false },
        ],
        total: 2,
      }),
    },
  ]);
  renderWithProviders(<RiskPage />);
  await userEvent.click(await screen.findByRole('button', { name: /Raise signal/ }));
  const d = await screen.findByRole('dialog');
  await within(d).findByRole('option', { name: /Sam/ });
  expect(within(d).getByRole('option', { name: /Gina Guest \(guest\)/ })).toBeInTheDocument();
});

it('a field that is not shown is not saved', async () => {
  const lv = {
    requireManaged: false,
    requireDiskEncryption: false,
    requireEdr: false,
    requireFirewall: false,
    requireDeviceCertificate: false,
    maxCheckinAgeMinutes: 60,
    minOsVersions: {},
  };
  const m = mockFetch([
    auth,
    {
      path: '/api/settings',
      handler: () => ({
        tenant: { name: 'Acme', slug: 'acme' },
        mtlsConfigured: false,
        session: { ttlMinutes: 720, idleMinutes: 60, accessSessionMinutes: 60 },
        settings: {
          requestLog: false,
          requestLogDays: 30,
          readAudit: false,
          fourEyes: false,
          unusualActivity: true,
          enforceGuardrails: true,
          supportContact: '',
          localLoginEnabled: true,
          recoveryCooloffHours: 24,
          guardrails: {},
          posture: lv,
        },
      }),
    },
    { method: 'PATCH', path: '/api/settings', handler: () => json(200, { ok: true }) },
  ]);
  renderWithProviders(<SettingsPage />);
  const sw = await screen.findByRole('switch', { name: /Log every request/ });
  await userEvent.click(sw);
  await userEvent.clear(await screen.findByLabelText(/Keep requests for/));
  await userEvent.click(sw);
  expect(screen.queryByLabelText(/Keep requests for/)).toBeNull();
  expect(screen.getByRole('button', { name: /Review & save/ })).toBeDisabled();
  expect(m.find('PATCH', '/api/settings')).toEqual([]);
});

it.each([[false], [true]])(
  'another provider: trust in its email addresses has to be given again (given: %s)',
  async (given) => {
    const m = mockFetch([
      S,
      { method: 'PATCH', path: '/api/identity-providers/i', handler: () => ({ retestRequired: true }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(
      <EditIdpModal
        idp={
          {
            id: 'i',
            name: 'Entra',
            kind: 'oidc',
            issuer_url: 'https://login.microsoftonline.com/x/v2.0',
            client_id: 'old',
            scopes: 'openid',
            enabled: true,
            trust_email_for_linking: true,
            claim_mappings: {},
            group_mappings: [],
          } as never
        }
        groups={[]}
        open
        onClose={() => {}}
        onSaved={() => {}}
      />,
    );
    await u.type(await screen.findByLabelText(/Client ID/), '2');
    expect(screen.getByRole('checkbox', { name: /Trust this provider's email/ })).not.toBeChecked();
    expect(screen.getByText(/linked again by their email address/)).toBeInTheDocument();
    if (given) await u.click(screen.getByRole('checkbox', { name: /Trust this provider's email/ }));
    expect(!!screen.queryByText('Confirm this again for the new provider')).toBe(!given);
    await u.click(screen.getByRole('button', { name: /Save/ }));
    await waitFor(() => expect(m.find('PATCH', '/api/identity-providers/i')).toHaveLength(1));
    expect(m.find('PATCH', '/api/identity-providers/i')[0]!.body).toEqual({
      clientId: 'old2',
      trustEmailForLinking: given,
    });
  },
  20000,
);

it('sign-in form: an old error is gone when it is opened again', async () => {
  mockFetch([
    S,
    { path: '/api/apps/a1/sign-in', handler: () => ({ kind: 'ssh', configured: false, seen: 'x' }) },
    {
      method: 'PUT',
      path: '/api/apps/a1/sign-in',
      handler: () =>
        json(400, {
          error: {
            code: 'VALIDATION_FAILED',
            message: 'Some fields are missing or invalid.',
            details: { fields: [{ path: 'logins.0', message: 'BAD LOGIN' }] },
          },
        }),
    },
  ]);
  const u = userEvent.setup();
  renderWithProviders(<SignInCard app={{ id: 'a1', name: 'B', app_type: 'ssh' } as never} editable />);
  await u.click(await screen.findByRole('button', { name: 'Set up' }));
  await u.type(screen.getByLabelText(/People may sign in as/), '9x');
  await u.type(screen.getByLabelText(/^Host key of the server/), 'SHA256:abc');
  await u.click(screen.getByRole('button', { name: 'Save' }));
  await screen.findByText('BAD LOGIN');
  await u.click(screen.getByRole('button', { name: 'Cancel' }));
  await u.click(screen.getByRole('button', { name: 'Set up' }));
  expect(screen.queryByText('BAD LOGIN')).toBeNull();
}, 20000);

it('an anchor: the answer belongs to what is asked, and to the log that is chosen', async () => {
  let n = 0;
  const m = mockFetch([
    S,
    { path: '/api/audit/sinks', handler: () => ({ items: [] }) },
    { path: '/api/audit/anchors', handler: () => ({ items: [], intervalMinutes: 60 }) },
    {
      method: 'POST',
      path: '/api/audit/verify-anchor',
      handler: () =>
        n++ ? json(500, { error: { code: 'INTERNAL', message: 'down' } }) : { ok: true, message: 'fine' },
    },
  ]);
  const u = userEvent.setup();
  renderWithProviders(<AuditStreaming canWrite installation />);
  await u.selectOptions(await screen.findByLabelText('Log'), 'installation');
  await u.type(screen.getByLabelText('Event #'), '5');
  await u.type(screen.getByLabelText('Hash'), 'a'.repeat(64));
  await u.click(screen.getByRole('button', { name: 'Verify' }));
  await screen.findByText('Intact');
  await u.clear(screen.getByLabelText('Event #'));
  await u.type(screen.getByLabelText('Event #'), '9');
  expect(screen.queryByText('Intact')).toBeNull();
  await u.click(screen.getByRole('button', { name: 'Verify' }));
  await waitFor(() => expect(m.find('POST', '/api/audit/verify-anchor')).toHaveLength(2));
  await screen.findByText('down');
  expect(screen.queryByText('Intact')).toBeNull();
  expect(m.find('POST', '/api/audit/verify-anchor')[0]!.body).toEqual({
    seq: 5,
    hash: 'a'.repeat(64),
    log: 'installation',
  });
}, 20000);

it('"End it now" clicked twice is one request', async () => {
  let n = 0;
  const m = mockFetch([
    S,
    {
      path: '/api/emergency-access/status',
      handler: () => ({
        activeSessions: [
          { id: 's', account: 'bg-x', startedAt: new Date().toISOString(), expiresAt: new Date().toISOString() },
        ],
        resealRequired: [],
        currentSessionIsEmergency: false,
      }),
    },
    {
      method: 'POST',
      path: '/api/emergency-access/sessions/s/end',
      handler: () =>
        n++ ? json(404, { error: { code: 'NOT_FOUND', message: 'No such active emergency session.' } }) : { ok: true },
    },
  ]);
  renderWithProviders(<EmergencyBanner />);
  const b = await screen.findByRole('button', { name: 'End it now' });
  fireEvent.click(b);
  fireEvent.click(b);
  await waitFor(() => expect(m.find('POST', '/api/emergency-access/sessions/s/end')).toHaveLength(1));
  await new Promise((r) => setTimeout(r, 200));
  expect(m.find('POST', '/api/emergency-access/sessions/s/end')).toHaveLength(1);
}, 20000);

it('mail by Google: after another key file, the next saves go through', async () => {
  let st: any = { clientId: 'a@p.iam', fromName: 'IT' };
  const seenOf = () => JSON.stringify(st);
  const codes: number[] = [];
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    {
      path: '/api/settings/email',
      handler: () => ({
        configured: true,
        auth: 'google',
        tenant: null,
        clientId: st.clientId,
        host: 'smtp.gmail.com',
        port: 587,
        security: 'starttls',
        username: 'm@c.test',
        hasPassword: true,
        fromAddress: 'm@c.test',
        fromName: st.fromName,
        seen: seenOf(),
      }),
    },
    {
      method: 'PUT',
      path: '/api/settings/email',
      handler: ({ body }: any) => {
        if (body.seen !== seenOf()) {
          codes.push(409);
          return conflict();
        }
        codes.push(200);
        st = {
          clientId: body.password ? JSON.parse(body.password).client_email : st.clientId,
          fromName: body.fromName,
        };
        return { ok: true };
      },
    },
  ]);
  renderWithProviders(<EmailCard />);
  const key = await screen.findByLabelText(/^Key file/);
  await userEvent.click(key);
  await userEvent.paste('{"client_email":"b@p.iam"}');
  const save = () => screen.getByRole('button', { name: /Save mail server/ });
  await userEvent.click(save());
  await waitFor(() => expect(codes).toEqual([200]));
  for (let i = 0; i < 3; i++) {
    await waitFor(() => expect(save()).toBeEnabled(), { timeout: 500 }).catch(() => 0);
    await userEvent.type(screen.getByLabelText(/^Sender name/), 'x');
    await userEvent.click(save());
    await waitFor(() => expect(codes).toHaveLength(i + 2));
  }
  expect(codes.join()).toBe('200,200,200,200');
});

it('alerts: after "someone else changed this" the next save goes through', async () => {
  let cats = ['emergency', 'lockouts', 'backups'];
  const codes: number[] = [];
  const seenOf = () => cats.join();
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    {
      path: '/api/settings/alerts',
      handler: () => ({
        emailConfigured: true,
        enabled: true,
        toAdmins: true,
        extraRecipients: [],
        categories: cats,
        admins: [],
        backupsMonitored: true,
        lastDeliveryAt: null,
        lastError: null,
        seen: seenOf(),
      }),
    },
    {
      method: 'PUT',
      path: '/api/settings/alerts',
      handler: ({ body }: any) => {
        if (body.seen !== seenOf()) {
          codes.push(409);
          return conflict();
        }
        codes.push(200);
        cats = body.categories;
        return { ok: true };
      },
    },
  ]);
  renderWithProviders(<AlertsCard />);
  await screen.findByRole('checkbox', { name: /Connectors/ });
  cats = ['lockouts', 'backups', 'emergency']; // a colleague switched one off and on again
  for (const now of [[409], [409, 200]]) {
    const box = screen.getByRole('checkbox', { name: /Connectors/ }) as HTMLInputElement;
    if (!box.checked) await userEvent.click(box);
    await userEvent.click(screen.getByRole('button', { name: 'Save alerts' }));
    await waitFor(() => expect(codes).toEqual(now));
    await new Promise((r) => setTimeout(r, 200));
  }
});

it('a link to a part of a page still leads there after signing in', async () => {
  mockFetch([
    { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false }) },
    { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
  ]);
  renderWithProviders(
    <>
      <App />
      <Here />
    </>,
    { route: '/admin/settings#alert-channels' },
  );
  await screen.findByLabelText('Password');
  expect(screen.getByTestId('here').textContent).toBe('/login?next=%2Fadmin%2Fsettings%23alert-channels');
});
