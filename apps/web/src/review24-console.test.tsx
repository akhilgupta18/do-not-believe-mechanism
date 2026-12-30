/** Console pages: fixes of the review of 2026-12-24. */
import { afterEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { DEFAULT_DEEPER, POLICY_TEMPLATES } from '@dnb/policy';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';
import { IdentityCheckDialog } from './components/IdentityCheck';
import { EditAppModal } from './components/EditAppModal';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import SettingsPage from './pages/admin/Settings';
import AgentDetailPage from './pages/admin/AgentDetail';
import AppDetailPage from './pages/admin/AppDetail';
import DeviceDetailPage from './pages/admin/DeviceDetail';
afterEach(() => vi.unstubAllGlobals());
const S = { path: '/api/auth/session', handler: () => session() };
const err = (message: string, fields: object[]) =>
  json(400, { error: { code: 'VALIDATION_FAILED', message, details: { fields } } });

it('the last wrong code: the warning of the server is shown', async () => {
  const c = (o = {}) => ({
    id: 'idc_1',
    method: 'email',
    status: 'pending',
    attemptsLeft: 1,
    expiresAt: '2026-12-26T12:15:00Z',
    decidedBy: null,
    ...o,
  });
  let done = false;
  mockFetch([
    S,
    {
      path: '/api/users/usr_bob/identity-check-methods',
      handler: () => ({
        device: { available: false, note: '' },
        email: { available: true, note: '' },
        second_admin: { available: true, note: '' },
        recoveryUntil: null,
      }),
    },
    { method: 'POST', path: '/api/users/usr_bob/identity-checks', handler: () => c() },
    {
      method: 'POST',
      path: '/api/identity-checks/idc_1/code',
      handler: () => {
        done = true;
        return err(
          "Too many wrong codes: this check has ended. If the caller can't read the right code, they may not be who they say.",
          [{ path: 'code', message: 'Wrong code' }],
        );
      },
    },
    { path: '/api/identity-checks/idc_1', handler: () => c(done ? { status: 'expired', attemptsLeft: 0 } : {}) },
  ]);
  renderWithProviders(
    <IdentityCheckDialog
      open
      onClose={() => {}}
      userId="usr_bob"
      userEmail="bob@corp"
      purpose="mfa_reset"
      onVerified={async () => {}}
    />,
  );
  await userEvent.click(await screen.findByRole('radio', { name: /Code to their work email/ }));
  await userEvent.click(screen.getByRole('button', { name: 'Start the check' }));
  await userEvent.type(await screen.findByLabelText(/Code the caller reads out/), '000000');
  await userEvent.click(screen.getByRole('button', { name: 'Check the code' }));
  expect(await screen.findByText(/may not be who they say/)).toBeInTheDocument();
}, 20000);

const builder = (extra: Parameters<typeof mockFetch>[0] = []) =>
  mockFetch([
    S,
    { path: '/api/groups', handler: () => ({ items: [{ id: 'grp_eng', name: 'Engineering', member_count: 2 }] }) },
    {
      path: '/api/apps',
      handler: () => ({ items: [{ id: 'app_g', name: 'GitLab', status: 'published', sensitivity: 'high' }] }),
    },
    {
      path: '/api/users',
      handler: () => ({
        items: [
          { id: 'usr_a', display_name: 'Alice', email: 'alice@x' },
          { id: 'usr_b', display_name: 'Bob', email: 'bob@x' },
        ],
        total: 2,
      }),
    },
    { path: /\/api\/users\/usr_/, handler: () => ({ devices: [] }) },
    { path: '/api/policies/templates', handler: () => ({ items: POLICY_TEMPLATES }) },
    ...extra,
  ]);
const newPolicy = () =>
  renderWithProviders(
    <Routes>
      <Route path="/admin/policies/new" element={<PolicyBuilderPage />} />
      <Route path="*" element={<p>elsewhere</p>} />
    </Routes>,
    { route: '/admin/policies/new' },
  );

it('a template applied while the JSON is open shows in the JSON', async () => {
  const m = builder([{ method: 'POST', path: '/api/policies', handler: () => ({ id: 'pol_1' }) }]);
  newPolicy();
  await userEvent.type(await screen.findByLabelText(/^Name/), 'P');
  await userEvent.click(await screen.findByRole('checkbox', { name: /Engineering/ }));
  await userEvent.click(await screen.findByRole('checkbox', { name: /GitLab/ }));
  await userEvent.click(screen.getByRole('tab', { name: /Advanced/ }));
  screen.getByLabelText('Policy JSON');
  await userEvent.click(screen.getAllByRole('button', { name: 'Use template' })[4]!); // read-only: no device requirement
  await userEvent.click(screen.getByRole('tab', { name: /Advanced/ }));
  const shown = JSON.parse((screen.getByLabelText('Policy JSON') as HTMLTextAreaElement).value);
  await userEvent.click(screen.getByRole('button', { name: 'Create policy' }));
  await waitFor(() => expect(m.find('POST', '/api/policies')).toHaveLength(1));
  expect(shown).toEqual(m.find('POST', '/api/policies')[0]!.body);
  expect(shown.obligations.readOnly).toBe(true);
}, 30000);

it('a simulation result goes away when another person is chosen', async () => {
  builder([
    {
      method: 'POST',
      path: '/api/policies/simulate',
      handler: () => ({
        decision: { outcome: 'ALLOW', reasons: ['Granted by X'], remediation: [], trace: [], monitor: [] },
        riskScore: 0,
        granted: true,
      }),
    },
  ]);
  newPolicy();
  await screen.findByRole('option', { name: /Alice/ });
  await screen.findByRole('option', { name: 'GitLab' });
  await userEvent.selectOptions(screen.getByLabelText('User'), 'usr_a');
  await userEvent.selectOptions(screen.getByLabelText('Application'), 'app_g');
  await userEvent.click(screen.getByRole('button', { name: 'Run simulation' }));
  expect(await screen.findByText('Granted by X')).toBeInTheDocument();
  await userEvent.selectOptions(screen.getByLabelText('User'), 'usr_b');
  await userEvent.selectOptions(screen.getByLabelText('Effect'), 'deny');
  expect(screen.queryByText('Granted by X')).toBeNull();
}, 20000);

it('a refused support contact says which field and why', async () => {
  mockFetch(
    [S, { path: /.*/, handler: () => ({ items: [] }) }].slice(0, 1).concat([
      { path: '/api/onboarding', handler: () => ({ organization: { name: 'Acme', domain: null }, steps: [] }) },
      {
        path: '/api/settings',
        handler: () => ({
          tenant: { name: 'Acme', slug: 'acme' },
          session: { ttlMinutes: 1, idleMinutes: 1, accessSessionMinutes: 1 },
          settings: {
            enforceGuardrails: true,
            guardrails: {},
            supportContact: 'IT',
            localLoginEnabled: true,
            recoveryCooloffHours: 24,
            posture: { minOsVersions: {}, maxCheckinAgeMinutes: 1440, deeper: DEFAULT_DEEPER },
          },
        }),
      },
      {
        method: 'PATCH',
        path: '/api/settings',
        handler: () =>
          err('Some fields are missing or invalid.', [
            { path: 'supportContact', message: 'Write a name, an email address or a phone number, not a web address' },
          ]),
      },
    ] as never),
  );
  renderWithProviders(<SettingsPage />);
  const f = await screen.findByLabelText(/Support contact/);
  await userEvent.clear(f);
  await userEvent.type(f, 'help.example.com');
  await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Apply/ }));
  expect(await screen.findByText('Settings were not saved')).toBeInTheDocument();
  expect(screen.queryByText(/not a web address/)).not.toBeNull();
}, 20000);

it('a path without a slash says which field and why', async () => {
  mockFetch([
    S,
    {
      path: '/api/agents/agt_1',
      handler: () => ({
        id: 'agt_1',
        name: 'Bot',
        description: '',
        kind: 'ai',
        status: 'active',
        token_ttl_seconds: 900,
        created_at: '2026-01-01T00:00:00Z',
        credentials: [],
        delegations: [],
        policies: [],
        activity: [],
      }),
    },
    {
      path: '/api/apps',
      handler: () => ({ items: [{ id: 'app_g', name: 'GitLab', app_type: 'web', sensitivity: 'high' }] }),
    },
    {
      method: 'POST',
      path: '/api/policies',
      handler: () =>
        err('Some fields are missing or invalid.', [
          { path: 'conditions.apiRules.pathPrefixes.0', message: 'Paths start with / and contain no spaces, ? or #' },
        ]),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
    </Routes>,
    { route: '/admin/agents/agt_1' },
  );
  await userEvent.click(await screen.findByRole('button', { name: 'Give access' }));
  const d = await screen.findByRole('dialog');
  await userEvent.click(await within(d).findByText('GitLab'));
  await userEvent.type(within(d).getByLabelText('Allowed path prefixes'), 'api/tickets');
  await userEvent.click(within(d).getByRole('button', { name: 'Create rule' }));
  expect(await screen.findByText('Some fields are missing or invalid.')).toBeInTheDocument();
  expect(screen.queryByText(/Paths start with/)).not.toBeNull();
}, 20000);

const app = (o = {}) =>
  ({
    id: 'app_w',
    name: 'Wiki',
    description: '',
    app_type: 'web',
    environment: 'production',
    protocol: 'https',
    internal_host: 'w.corp',
    internal_port: 443,
    public_alias: 'wiki',
    sensitivity: 'low',
    connector_group_id: 'cg',
    status: 'published',
    connectors: [],
    connectorHealthy: true,
    policies: [],
    pendingPolicyRequests: [],
    canEdit: true,
    launchUrl: null,
    secret_version: 1,
    created_at: '2026-01-01T00:00:00Z',
    guardrail: null,
    ...o,
  }) as never;
it('an edit that withdraws a request says so', async () => {
  mockFetch([
    S,
    { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
    { path: '/api/connector-groups', handler: () => ({ items: [] }) },
    {
      method: 'PATCH',
      path: '/api/apps/app_w',
      handler: () => ({
        ok: true,
        requestsWithdrawn: 1,
        note: 'The policy request for this app was withdrawn, because the app is no longer what was asked for. Request it again.',
      }),
    },
  ]);
  renderWithProviders(<EditAppModal app={app({ status: 'draft' })} open onClose={() => {}} onSaved={() => {}} />);
  const p = await screen.findByLabelText(/^Port/);
  await waitFor(() => expect(p).toBeEnabled());
  await userEvent.clear(p);
  await userEvent.type(p, '8443');
  await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
  expect(await screen.findByText('Wiki updated')).toBeInTheDocument();
  expect(screen.queryByText(/withdrawn/)).not.toBeNull();
}, 20000);
it('an app that only a monitor-mode policy covers: nobody can access it', async () => {
  mockFetch([
    S,
    {
      path: '/api/apps/app_w',
      handler: () =>
        app({
          policies: [
            { id: 'p', name: 'Pilot', effect: 'allow', mode: 'monitor', enabled: true, summary: '[Monitor only]' },
          ],
        }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/apps/:id" element={<AppDetailPage />} />
    </Routes>,
    { route: '/admin/apps/app_w' },
  );
  expect(await screen.findByRole('heading', { name: /Wiki/ })).toBeInTheDocument();
  expect(screen.queryByText('Nobody can access this app yet')).not.toBeNull();
});
it('the page of a lost device says it is lost', async () => {
  mockFetch([
    S,
    {
      path: '/api/devices/d1',
      handler: () => ({
        id: 'd1',
        name: 'Laptop',
        user_id: 'u',
        user_name: 'Bob',
        os_type: 'linux',
        os_version: '6',
        managed: true,
        ownership: 'corporate',
        posture_status: 'blocked',
        lost_at: '2026-12-01T00:00:00Z',
        created_at: '2026-01-01T00:00:00Z',
        history: [],
      }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/devices/:id" element={<DeviceDetailPage />} />
    </Routes>,
    { route: '/admin/devices/d1' },
  );
  expect(await screen.findByRole('heading', { name: 'Laptop' })).toBeInTheDocument();
  expect(screen.getAllByText(/Lost or stolen/i).length).toBeGreaterThan(0);
  expect(screen.queryByRole('button', { name: /Report lost/ })).toBeNull();
});
it('unticking the only tier keeps the tier list open', async () => {
  builder();
  newPolicy();
  await userEvent.click(await screen.findByRole('radio', { name: 'Sensitivity tiers' }));
  await userEvent.click(screen.getByRole('checkbox', { name: 'High' }));
  expect(screen.queryByRole('checkbox', { name: 'Low' })).not.toBeNull();
});
it('an owner whose simulation has no trace is not told that no policy was evaluated', async () => {
  mockFetch([
    {
      path: '/api/auth/session',
      handler: () =>
        session({
          user: user({
            roles: ['user', 'app_owner'],
            permissions: ['apps:read', 'policies:read', 'policies:request', 'users:read', 'groups:read'],
          }),
        }),
    },
    { path: '/api/groups', handler: () => ({ items: [] }) },
    { path: '/api/apps', handler: () => ({ items: [{ id: 'app_g', name: 'GitLab', status: 'published' }] }) },
    {
      path: '/api/users',
      handler: () => ({ items: [{ id: 'usr_a', display_name: 'Alice', email: 'a@x' }], total: 1 }),
    },
    { path: '/api/users/usr_a', handler: () => ({ devices: [] }) },
    { path: '/api/policies/templates', handler: () => ({ items: [] }) },
    {
      method: 'POST',
      path: '/api/policies/simulate',
      handler: () => ({
        decision: { outcome: 'ALLOW', reasons: ['Granted by X'], remediation: [], monitor: [] },
        granted: true,
      }),
    },
  ]);
  newPolicy();
  await screen.findByText('Request a policy');
  await screen.findByRole('option', { name: /Alice/ }); // what isn't in the list yet can't be chosen
  await userEvent.selectOptions(screen.getByLabelText('User'), 'usr_a');
  await screen.findByRole('option', { name: 'GitLab' });
  await userEvent.selectOptions(screen.getByLabelText('Application'), 'app_g');
  await userEvent.click(screen.getByRole('button', { name: 'Run simulation' }));
  await screen.findByText('Granted by X');
  expect(screen.queryByRole('button', { name: /Evaluation trace/ })).toBeNull();
  expect(screen.queryByText(/No policies were evaluated/)).toBeNull();
}, 20000);

it('leaving a half-filled policy asks first; an untouched one does not', async () => {
  builder();
  newPolicy();
  await screen.findByLabelText(/^Name/);
  const ask = vi.fn(() => false);
  vi.stubGlobal('confirm', ask);
  await userEvent.type(screen.getByLabelText(/^Name/), 'Half');
  await userEvent.click(screen.getByRole('link', { name: 'Policies' }));
  expect(ask).toHaveBeenCalledTimes(1);
  expect(screen.getByLabelText(/^Name/)).toHaveValue('Half');
  ask.mockReturnValue(true);
  await userEvent.click(screen.getByRole('link', { name: 'Policies' }));
  expect(await screen.findByText('elsewhere')).toBeInTheDocument();
}, 20000);
