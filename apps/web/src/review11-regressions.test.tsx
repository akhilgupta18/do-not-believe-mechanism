/** Full review 2026-12-09, step 4: screens and workflows (server side: tests/api/review11.test.ts). */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes, useLocation } from 'react-router-dom';
import { App } from './App';
import { IdentityCheckDialog } from './components/IdentityCheck';
import { RecoveryFlow } from './components/Recovery';
import { SsoLinkCard } from './components/SsoLinkCard';
import { openPendingWindow } from './lib/popup';
import AppWizardPage from './pages/admin/AppWizard';
import AuditPage from './pages/admin/Audit';
import GroupDetailPage from './pages/admin/GroupDetail';
import IdpWizardPage from './pages/admin/IdpWizard';
import PoliciesPage from './pages/admin/Policies';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import SessionsPage from './pages/admin/Sessions';
import SettingsPage from './pages/admin/Settings';
import UserDetailPage from './pages/admin/UserDetail';
import { json, mockFetch, renderWithProviders, session, user, type MockCall } from './test/utils';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  sessionStorage.clear();
});
const admin = { path: '/api/auth/session', handler: () => session() };
const query = (c: MockCall) => new URL(c.url, 'http://x').searchParams;
const conflict = () =>
  json(409, {
    error: {
      code: 'CONFLICT',
      message: 'Someone else changed this policy since you opened it.',
      details: { reason: 'POLICY_CHANGED' },
    },
  });
const unauthenticated = () => json(401, { error: { code: 'UNAUTHENTICATED', message: 'Please sign in to continue.' } });

describe('identity provider wizard', () => {
  const draft = (over = {}) => ({
    id: 'idp_new',
    name: 'Okta',
    kind: 'oidc',
    enabled: false,
    last_test_at: null,
    last_test_result: null,
    ...over,
  });
  const toClaims = async () => {
    await userEvent.click(await screen.findByRole('radio', { name: /Generic OIDC/ }));
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await userEvent.type(screen.getByLabelText(/Issuer URL/), 'https://idp.example.com');
    await userEvent.click(screen.getByRole('button', { name: 'Validate' }));
    await screen.findByText(/Issuer validated/);
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await userEvent.type(screen.getByLabelText(/Client ID/), 'dnb');
    for (let i = 0; i < 3; i++) await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
  };
  const common = [
    admin,
    { path: '/api/groups', handler: () => ({ items: [] }) },
    { path: '/api/identity-providers', handler: () => ({ items: [], redirectUri: 'https://dnb/cb' }) },
    {
      method: 'POST',
      path: '/api/identity-providers/discover',
      handler: () => ({
        ok: true,
        issuer: 'https://idp.example.com',
        authorizationEndpoint: 'a',
        tokenEndpoint: 't',
        jwksUri: 'j',
        algorithms: ['RS256'],
        redirectUri: 'https://dnb/cb',
      }),
    },
  ];

  it("keeps the test result on screen, and judges it by the server's clock (an hour off from this browser's)", async () => {
    vi.spyOn(window, 'open').mockReturnValue({
      closed: false,
      opener: null,
      location: { href: '' },
      close: vi.fn(),
    } as unknown as Window);
    const serverNow = Date.now() - 3_600_000;
    let polls = 0;
    const m = mockFetch([
      ...common,
      { method: 'PATCH', path: '/api/identity-providers/idp_new', handler: () => ({ ok: true }) },
      { method: 'POST', path: '/api/identity-providers', handler: () => json(201, { id: 'idp_new' }) },
      {
        method: 'POST',
        path: '/api/identity-providers/idp_new/test',
        handler: () => ({
          testUrl: '/api/auth/oidc/idp_new/start?test=1',
          startedAt: new Date(serverNow).toISOString(),
        }),
      },
      // First an older, failed test; then this one's result.
      {
        path: '/api/identity-providers/idp_new',
        handler: () =>
          ++polls < 2
            ? draft({
                last_test_at: new Date(serverNow - 1000).toISOString(),
                last_test_result: { ok: false, error: 'old failure' },
              })
            : draft({
                last_test_at: new Date(serverNow + 2000).toISOString(),
                last_test_result: { ok: true, email: 'eve@corp' },
              }),
      },
    ]);
    renderWithProviders(<IdpWizardPage />);
    await toClaims();
    await userEvent.click(screen.getByRole('button', { name: /Save & test login/ }));
    expect(await screen.findByText('Test login succeeded', undefined, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText(/old failure/)).toBeNull();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.getByText('eve@corp')).toBeInTheDocument(); // it stays
    expect(screen.queryByText(/Waiting for the test login/)).toBeNull();
    expect(screen.getByRole('button', { name: /^Continue/ })).toHaveTextContent(/^Continue\s*$/); // not "without a passing test"
    expect(screen.queryByText('Settings changed since the last test')).toBeNull();
    // Going back and changing something: the result no longer counts, and the change is saved before enabling.
    for (let i = 0; i < 3; i++) await userEvent.click(screen.getByRole('button', { name: 'Back' }));
    await userEvent.type(screen.getByLabelText(/Client ID/), '-2');
    for (let i = 0; i < 3; i++) await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    expect(screen.getByText('Settings changed since the last test')).toBeInTheDocument();
    expect(screen.queryByText('Test login succeeded')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Continue without a passing test' }));
    await screen.findByRole('button', { name: 'Enable Generic OIDC' });
    expect(
      m.find('PATCH', '/api/identity-providers/idp_new').map((c) => (c.body as { clientId: string }).clientId),
    ).toEqual(['dnb-2']);
  }, 20_000);

  it('another provider type after a saved draft starts a new draft and removes the old one', async () => {
    vi.spyOn(window, 'open').mockReturnValue(null);
    let n = 0;
    const m = mockFetch([
      ...common,
      { method: 'POST', path: '/api/identity-providers', handler: () => json(201, { id: `idp_${++n}` }) },
      { path: /^\/api\/identity-providers\/idp_\d$/, handler: () => draft() },
      { method: 'DELETE', path: '/api/identity-providers/idp_1', handler: () => ({ ok: true }) },
      { method: 'POST', path: /\/test$/, handler: () => ({ testUrl: '/x', startedAt: new Date().toISOString() }) },
    ]);
    renderWithProviders(<IdpWizardPage />);
    await userEvent.click(await screen.findByRole('radio', { name: /SAML 2.0/ }));
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await userEvent.type(screen.getByLabelText(/IdP single sign-on URL/), 'https://idp.example.com/sso');
    await userEvent.type(screen.getByLabelText(/IdP signing certificate/), '-----BEGIN CERTIFICATE-----');
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await screen.findByText('Configure these in your IdP');
    await userEvent.click(screen.getByRole('button', { name: 'Back' }));
    await userEvent.click(screen.getByRole('button', { name: 'Back' }));
    await toClaims();
    await userEvent.click(screen.getByRole('button', { name: /Save & run test again/ }));
    await waitFor(() => expect(m.find('DELETE', '/api/identity-providers/idp_1')).toHaveLength(1));
    expect(m.find('POST', '/api/identity-providers').map((c) => (c.body as { kind: string }).kind)).toEqual([
      'saml',
      'oidc',
    ]);
    expect(m.calls.some((c) => c.method === 'PATCH')).toBe(false);
  }, 20_000);
});

describe('policies changed by someone else', () => {
  const policy = (over = {}) => ({
    id: 'pol_1',
    name: 'Wiki',
    description: '',
    enabled: true,
    mode: 'monitor',
    effect: 'allow',
    priority: 100,
    subjects: { groups: ['grp_eng'] },
    targets: { applications: ['app_wiki'] },
    conditions: {},
    obligations: {},
    status: 'active',
    version: 3,
    summary: 'Allow Engineering',
    ...over,
  });
  it('switching one off sends the version on screen; a refusal changes nothing and reloads the list', async () => {
    const m = mockFetch([
      admin,
      { path: '/api/policies', handler: () => ({ items: [policy()] }) },
      {
        method: 'POST',
        path: '/api/policies/impact',
        handler: () => ({ evaluated: 1, gained: 0, lost: 0, changed: 0, changes: [], assumptions: '' }),
      },
      { method: 'PATCH', path: '/api/policies/pol_1', handler: conflict },
    ]);
    renderWithProviders(<PoliciesPage />);
    await userEvent.click(await screen.findByRole('switch', { name: 'Disable Wiki' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Disable policy' }));
    expect(await screen.findByText('Nothing was changed')).toBeInTheDocument();
    expect(m.find('PATCH', '/api/policies/pol_1')[0]!.body).toMatchObject({ enabled: false, version: 3 });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(m.find('GET', '/api/policies')).toHaveLength(2);
  });

  it('the editor sends the version it loaded, and can load the latest one after a refusal', async () => {
    let theirs = false;
    let down = true;
    const m = mockFetch([
      admin,
      { path: '/api/policies/templates', handler: () => ({ items: [] }) },
      {
        path: '/api/policies/pol_1',
        handler: () =>
          theirs && down
            ? json(503, { error: { code: 'INTERNAL', message: 'down' } })
            : theirs
              ? policy({ name: 'Their name', version: 4 })
              : policy(),
      },
      { path: '/api/groups', handler: () => ({ items: [{ id: 'grp_eng', name: 'Engineering', member_count: 1 }] }) },
      { path: '/api/apps', handler: () => ({ items: [{ id: 'app_wiki', name: 'Wiki', status: 'published' }] }) },
      { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
      {
        method: 'PATCH',
        path: '/api/policies/pol_1',
        handler: () => {
          theirs = true;
          return conflict();
        },
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/policies/:id" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/admin/policies/pol_1' },
    );
    const name = await screen.findByLabelText(/^Name/);
    await userEvent.type(name, ' mine');
    await userEvent.click(screen.getByRole('tab', { name: /Advanced/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    // The latest version can't be loaded: nothing is thrown away.
    await userEvent.click(await screen.findByRole('button', { name: /load the latest version/ }));
    expect(await screen.findByText(/Your changes are still here/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /load the latest version/ })).toBeInTheDocument();
    down = false;
    await userEvent.click(screen.getByRole('button', { name: /load the latest version/ }));
    // Back in the form: the JSON editor no longer holds the old text.
    await waitFor(() => expect(screen.getByLabelText(/^Name/)).toHaveValue('Their name'));
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() =>
      expect(m.find('PATCH', '/api/policies/pol_1').map((c) => (c.body as { version: number }).version)).toEqual([
        3, 4,
      ]),
    );
  });
});

describe('people pickers in a large organization', () => {
  const people = Array.from({ length: 100 }, (_, i) => ({
    id: `usr_${i}`,
    display_name: `Person ${i}`,
    email: `p${i}@corp`,
  }));
  const zoe = { id: 'usr_zoe', display_name: 'Zoe Last', email: 'zoe@corp' };
  const users = {
    path: '/api/users',
    handler: (c: MockCall) =>
      query(c).get('q') === 'zoe'
        ? { items: [zoe], total: 1 }
        : query(c).get('ids')
          ? { items: [zoe], total: 1 }
          : { items: people, total: 2400 },
  };

  it('"Add members" finds anyone by searching on the server, and keeps people already ticked', async () => {
    const m = mockFetch([
      admin,
      users,
      { path: '/api/groups/grp_1', handler: () => ({ id: 'grp_1', name: 'Eng', description: '', members: [] }) },
      { method: 'PUT', path: '/api/groups/grp_1/members', handler: () => ({ added: 2 }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/g/:id" element={<GroupDetailPage />} />
      </Routes>,
      { route: '/g/grp_1' },
    );
    await userEvent.click((await screen.findAllByRole('button', { name: 'Add members' }))[0]!);
    expect(await screen.findByText(/Showing 100 of 2400 people/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('checkbox', { name: /Person 7p7@corp/ }));
    await userEvent.type(screen.getByRole('searchbox', { name: 'Filter Users' }), 'zoe');
    await userEvent.click(await screen.findByRole('checkbox', { name: /Zoe Last/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Add 2 members' }));
    await waitFor(() =>
      expect(m.find('PUT', '/api/groups/grp_1/members')[0]!.body).toEqual({ userIds: ['usr_7', 'usr_zoe'] }),
    );
  });

  it('someone already chosen keeps their name although they are not among the first matches', async () => {
    const m = mockFetch([
      admin,
      users,
      { path: '/api/policies/templates', handler: () => ({ items: [] }) },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      { path: '/api/apps', handler: () => ({ items: [] }) },
      {
        path: '/api/policies/pol_1',
        handler: () => ({
          id: 'pol_1',
          name: 'P',
          description: '',
          enabled: true,
          mode: 'monitor',
          effect: 'allow',
          priority: 100,
          subjects: { users: ['usr_zoe'] },
          targets: { all: true },
          conditions: {},
          obligations: {},
          status: 'active',
          version: 1,
          summary: '',
        }),
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/p/:id" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/p/pol_1' },
    );
    await waitFor(() => expect(screen.getByTestId('policy-preview')).toHaveTextContent('Zoe Last'));
    expect(screen.getByRole('checkbox', { name: /Zoe Last/ })).toBeChecked();
    expect(
      m
        .find('GET', '/api/users')
        .filter((c) => query(c).get('ids'))
        .map((c) => query(c).get('ids')),
    ).toEqual(['usr_zoe']);
  });
});

it('a chosen person is "unknown" only when the server says so, not when the lookup failed', async () => {
  const others = [{ id: 'usr_1', display_name: 'One', email: 'one@corp' }];
  let fail = true;
  mockFetch([
    admin,
    {
      path: '/api/users',
      handler: (c) =>
        !query(c).get('ids')
          ? { items: others, total: 1 }
          : fail
            ? json(503, { error: { code: 'INTERNAL', message: 'down' } })
            : { items: [], total: 0 },
    },
    { path: '/api/policies/templates', handler: () => ({ items: [] }) },
    { path: '/api/groups', handler: () => ({ items: [] }) },
    { path: '/api/apps', handler: () => ({ items: [] }) },
    {
      path: '/api/policies/pol_1',
      handler: () => ({
        id: 'pol_1',
        name: 'P',
        description: '',
        enabled: true,
        mode: 'monitor',
        effect: 'deny',
        priority: 100,
        subjects: { users: ['usr_zoe'] },
        targets: { all: true },
        conditions: {},
        obligations: {},
        status: 'active',
        version: 1,
        summary: '',
      }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/p/:id" element={<PolicyBuilderPage />} />
    </Routes>,
    { route: '/p/pol_1' },
  );
  expect(await screen.findByRole('checkbox', { name: /Name could not be loaded/ })).toBeChecked();
  expect(screen.queryByText(/Unknown or deleted/)).toBeNull();
  fail = false;
  await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
  expect(await screen.findByRole('checkbox', { name: /Unknown or deleted user/ })).toBeChecked();
});

it('session search asks the server, and says when the list is cut off', async () => {
  const row = {
    id: 'as_1',
    user_id: 'u',
    user_email: 'bob@corp',
    app_id: 'a',
    app_name: 'Wiki',
    sensitivity: 'low',
    outcome: 'ALLOW',
    obligations: {},
    created_at: new Date().toISOString(),
    last_activity_at: null,
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    terminated_at: null,
    terminated_by: null,
    termination_reason: null,
    source_ip: '10.0.0.1',
    device_name: null,
    posture_status: null,
  };
  const m = mockFetch([
    admin,
    {
      path: '/api/sessions',
      handler: (c) => (query(c).get('q') ? { items: [], truncated: false } : { items: [row], truncated: true }),
    },
  ]);
  renderWithProviders(<SessionsPage />);
  expect(await screen.findByText(/Search to find older ones/)).toBeInTheDocument();
  await userEvent.type(screen.getByRole('searchbox', { name: 'Search sessions' }), 'zoe');
  expect(await screen.findByText('No sessions match')).toBeInTheDocument();
  expect(query(m.find('GET', '/api/sessions').at(-1)!).get('q')).toBe('zoe');
});

describe('app wizard without connector groups', () => {
  const owner = user({
    roles: ['user', 'app_owner'],
    permissions: [
      'apps:read',
      'apps:write:owned',
      'connectors:read',
      'groups:read',
      'users:read',
      'policies:read',
      'policies:request',
    ],
  });
  const toGroups = async () => {
    await userEvent.click(await screen.findByRole('radio', { name: /Web app/ }));
    await userEvent.type(screen.getByLabelText(/Application name/), 'Team Wiki');
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await userEvent.type(screen.getByLabelText(/Internal hostname/), 'wiki.corp');
    for (let i = 0; i < 2; i++) await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await userEvent.click(screen.getByRole('radio', { name: /medium/i }));
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
  };
  it('an app owner can finish with a draft, and is told who can help', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: owner }) },
      { path: '/api/connector-groups', handler: () => ({ items: [] }) },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      { method: 'POST', path: '/api/apps', handler: () => json(201, { id: 'app_1' }) },
    ]);
    renderWithProviders(<AppWizardPage />);
    await toGroups();
    expect(await screen.findByText(/Only an administrator can create one/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Continue/ }));
    await userEvent.click(screen.getByRole('checkbox', { name: /Skip, I'll do it later/ }));
    for (let i = 0; i < 2; i++) await userEvent.click(screen.getByRole('button', { name: /Continue|Skip test/ }));
    expect(screen.getByRole('button', { name: 'Publish' })).toBeDisabled();
    await userEvent.click(screen.getByRole('button', { name: 'Save as draft' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/apps')[0]!.body).toMatchObject({ name: 'Team Wiki', connectorGroupId: null }),
    );
  });
  it('a failed request is shown as that, not as "no connector groups"', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: owner }) },
      { path: '/api/connector-groups', handler: () => json(500, { error: { code: 'INTERNAL', message: 'Boom' } }) },
      { path: '/api/groups', handler: () => ({ items: [] }) },
    ]);
    renderWithProviders(<AppWizardPage />);
    await toGroups();
    expect(await screen.findByText('Connector groups could not be loaded')).toBeInTheDocument();
    expect(screen.queryByText('No connector groups yet')).toBeNull();
  });
});

describe('edits not saved yet are kept', () => {
  it('settings: a half-failed save keeps the other edits', async () => {
    let name = 'Acme';
    mockFetch([
      admin,
      { path: '/api/onboarding', handler: () => ({ organization: { name, domain: null }, steps: [] }) },
      {
        path: '/api/settings',
        handler: () => ({
          tenant: { name, slug: 'acme' },
          mtlsConfigured: false,
          session: { ttlMinutes: 480, idleMinutes: 30, accessSessionMinutes: 60 },
          settings: {
            enforceGuardrails: true,
            guardrails: { low: {}, medium: {}, high: {}, critical: {} },
            supportContact: 'IT',
            localLoginEnabled: true,
            recoveryCooloffHours: 24,
            posture: { minOsVersions: {}, maxCheckinAgeMinutes: 1440 },
          },
        }),
      },
      {
        method: 'PUT',
        path: '/api/onboarding/organization',
        handler: (c) => {
          name = (c.body as { name: string }).name;
          return { ok: true };
        },
      },
      {
        method: 'PATCH',
        path: '/api/settings',
        handler: () => json(500, { error: { code: 'INTERNAL', message: 'Boom' } }),
      },
    ]);
    renderWithProviders(<SettingsPage />);
    const org = await screen.findByLabelText('Organization name');
    const contact = screen.getByLabelText('Support contact');
    await userEvent.type(org, ' Corp');
    await userEvent.clear(contact);
    await userEvent.type(contact, 'ext. 4000');
    await userEvent.click(screen.getByRole('button', { name: /Review & save \(2\)/ }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getAllByRole('button').at(-1)!);
    expect(await screen.findByText(/organization name was saved, but the other settings were not/)).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /Review & save \(1\)/ })).toBeInTheDocument(); // the name is saved, the contact still to do
    expect(screen.getByLabelText('Support contact')).toHaveValue('ext. 4000');
  });

  it("a person's role ticks survive another action on the page", async () => {
    let status = 'disabled';
    const m = mockFetch([
      admin,
      { path: '/api/identity-checks', handler: () => ({ items: [] }) },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      {
        path: '/api/users/usr_bob',
        handler: () => ({
          id: 'usr_bob',
          email: 'bob@corp',
          display_name: 'Bob',
          status,
          mfa_enrolled: true,
          last_login_at: null,
          created_at: '2026-01-01T00:00:00Z',
          idp_id: null,
          failed_logins: 0,
          locked_until: null,
          groups: [],
          roles: ['user'],
          devices: [],
          sessions: [],
          risk: [],
        }),
      },
      {
        method: 'PATCH',
        path: '/api/users/usr_bob',
        handler: () => {
          status = 'active';
          return { ok: true };
        },
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/u/:id" element={<UserDetailPage />} />
      </Routes>,
      { route: '/u/usr_bob' },
    );
    await userEvent.click(await screen.findByRole('checkbox', { name: /Auditor/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Enable' }));
    await waitFor(() => expect(m.find('GET', '/api/users/usr_bob')).toHaveLength(2));
    expect(await screen.findByRole('button', { name: 'Disable' })).toBeInTheDocument(); // the page did reload
    expect(screen.getByRole('checkbox', { name: /Auditor/ })).toBeChecked();
    expect(screen.getByRole('button', { name: 'Save roles' })).toBeInTheDocument();
  });
});

it('the audit export link carries the filters on screen', async () => {
  mockFetch([
    admin,
    { path: '/api/audit', handler: () => ({ items: [], nextCursor: null }) },
    { path: '/api/audit/sinks', handler: () => ({ items: [] }) },
    { path: '/api/audit/anchors', handler: () => ({ items: [] }) },
    { method: 'POST', path: '/api/onboarding/audit-reviewed', handler: () => ({}) },
  ]);
  renderWithProviders(<AuditPage />, { route: '/admin/audit?targetId=app_wiki' });
  await userEvent.selectOptions(await screen.findByLabelText('Result'), 'denied');
  await userEvent.type(screen.getByRole('searchbox', { name: 'Search audit events' }), 'bob');
  const link = screen.getByRole('link', { name: 'Export filtered NDJSON' });
  await waitFor(() => expect(link).toHaveAttribute('href', '/api/audit/export?result=denied&q=bob&targetId=app_wiki'));
  // "To" covers the whole local day, to the last microsecond.
  fireEvent.change(screen.getByLabelText('To date'), { target: { value: '2026-11-30' } });
  const to = new URL(link.getAttribute('href')!, 'http://x').searchParams.get('to')!;
  expect(to).toMatch(/59\.999999Z$/);
  expect(Date.parse(to)).toBe(new Date('2026-12-01T00:00:00').getTime() - 1);
});

describe('recovery page', () => {
  const started = { active: true, emailOk: false, needsDevice: true, deviceOk: false, ready: false };
  const start = async (poll: () => unknown, props = {}) => {
    const m = mockFetch([
      admin,
      { method: 'POST', path: '/api/auth/recovery/start', handler: () => started },
      { method: 'POST', path: '/api/auth/recovery/code', handler: () => ({ ...started, emailOk: true }) },
      { path: '/api/auth/recovery', handler: poll },
    ]);
    renderWithProviders(<RecoveryFlow onDone={() => undefined} {...props} />);
    await userEvent.click(screen.getByRole('button', { name: 'Email me a code' }));
    await userEvent.click(await screen.findByLabelText('Code from the email'));
    await userEvent.paste(' 654 321\n');
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(m.find('POST', '/api/auth/recovery/code')[0]!.body).toEqual({ code: '654321' }); // pasted with spaces
    return m;
  };
  it('says so when it was refused AFTER it had already been waiting, and leads back to sign-in', async () => {
    let n = 0;
    const onSignIn = vi.fn();
    await start(() => (++n === 1 ? { ...started, emailOk: true } : unauthenticated()), { onSignIn });
    expect(await screen.findByText(/still signed in on another device/)).toBeInTheDocument();
    expect(await screen.findByText(/refused on your other device/, undefined, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByText(/This page continues by itself/)).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Back to sign-in' }));
    expect(onSignIn).toHaveBeenCalled();
  }, 15_000);
  it('says so when it expired, and can start again', async () => {
    await start(() => ({ active: false }));
    expect(await screen.findByText(/recovery expired/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Email me a code' })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Start again' }));
    expect(screen.getByRole('button', { name: 'Email me a code' })).toBeInTheDocument();
  });
  it('a network problem is not taken for a refusal', async () => {
    let n = 0;
    await start(() =>
      ++n === 1
        ? json(503, { error: { code: 'INTERNAL', message: 'down' } })
        : { ...started, emailOk: true, deviceOk: true, ready: true },
    );
    expect(await screen.findByRole('button', { name: /Finish and set up/ }, { timeout: 8000 })).toBeInTheDocument();
  }, 15_000);
});

it('help desk: a code pasted with a space is accepted', async () => {
  const check = {
    id: 'idc_1',
    method: 'email',
    status: 'pending',
    expiresAt: '2026-12-13T12:00:00Z',
    decidedBy: null,
    attemptsLeft: 5,
  };
  const m = mockFetch([
    admin,
    {
      path: '/api/users/usr_bob/identity-check-methods',
      handler: () => ({
        device: { available: false, note: '' },
        email: { available: true, note: '' },
        second_admin: { available: false, note: '' },
        recoveryUntil: null,
      }),
    },
    { method: 'POST', path: '/api/identity-checks/idc_1/code', handler: () => ({ ...check, status: 'verified' }) },
  ]);
  renderWithProviders(
    <IdentityCheckDialog
      open
      onClose={() => undefined}
      userId="usr_bob"
      userEmail="bob@corp"
      purpose="mfa_reset"
      onVerified={async () => undefined}
      resume={check as never}
    />,
  );
  await userEvent.click(await screen.findByLabelText(/Code the caller reads out/));
  await userEvent.paste('123 456');
  await userEvent.click(screen.getByRole('button', { name: 'Check the code' }));
  expect(m.find('POST', '/api/identity-checks/idc_1/code')[0]!.body).toEqual({ code: '123456' });
});

describe('portal: getting past an MFA requirement', () => {
  const Where = () => {
    const l = useLocation();
    return <output data-testid="where">{l.pathname}</output>;
  };
  const portal = (verifyWith: string, logout: () => unknown = () => ({ ok: true })) => {
    const decision = {
      outcome: 'REQUIRE_MFA',
      code: 'MFA_REQUIRED',
      obligations: {},
      reasons: ['Needs MFA.'],
      remediation: [],
    };
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          session({
            isAdmin: false,
            user: user({ roles: ['user'], permissions: ['portal:use'], authStrength: 'password' }),
          }),
      },
      {
        path: '/api/portal/me',
        handler: () => ({
          user: { id: 'u', email: 'b@x', displayName: 'Bob', groups: [], authStrength: 'password' },
          device: null,
          requiredActions: [{ kind: 'mfa', title: 'MFA', description: '' }],
          verifyWith,
        }),
      },
      {
        path: '/api/portal/apps',
        handler: () => ({
          items: [
            {
              id: 'app_1',
              name: 'GitLab',
              description: '',
              icon: '',
              appType: 'web',
              sensitivity: 'high',
              environment: 'production',
              alias: 'gitlab',
              entitled: true,
              status: 'action_required',
              decision,
            },
          ],
        }),
      },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
      {
        method: 'POST',
        path: '/api/portal/apps/app_1/access',
        handler: () => json(403, { error: { code: 'MFA_REQUIRED', message: 'MFA', details: decision } }),
      },
      { method: 'POST', path: '/api/auth/logout', handler: logout },
    ]);
    renderWithProviders(
      <>
        <App />
        <Where />
      </>,
      { route: '/portal' },
    );
    return m;
  };
  it('without an authenticator it leads to setting one up, never to signing out', async () => {
    const m = portal('setup');
    expect(await screen.findByRole('link', { name: 'Set up MFA' })).toHaveAttribute('href', '/portal/security');
    await userEvent.click(await screen.findByRole('button', { name: /Open GitLab/ }));
    expect(within(await screen.findByRole('dialog')).getByRole('link', { name: 'Set up MFA' })).toHaveAttribute(
      'href',
      '/portal/security',
    );
    expect(screen.queryByRole('button', { name: 'Verify with MFA' })).toBeNull();
    expect(m.find('POST', '/api/auth/logout')).toHaveLength(0);
  });
  it('coming back from setting one up asks again what is still to do', async () => {
    const m = portal('setup');
    await userEvent.click(await screen.findByRole('link', { name: 'Set up MFA' }));
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/portal/security'));
    const before = m.find('GET', '/api/portal/me').length;
    await userEvent.click(screen.getAllByRole('link', { name: /My apps/ })[0]!);
    await waitFor(() => expect(m.find('GET', '/api/portal/me').length).toBe(before + 1));
  });
  it('with a passkey it offers the passkey', async () => {
    portal('passkey');
    expect(await screen.findByRole('button', { name: 'Verify with a passkey' })).toBeInTheDocument();
    await userEvent.click(await screen.findByRole('button', { name: /Open GitLab/ }));
    expect(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Verify with a passkey' }),
    ).toBeInTheDocument();
  });
  it('a sign-out that failed is reported, and the person stays where they are', async () => {
    portal('sign_in', () => json(503, { error: { code: 'INTERNAL', message: 'Try later' } }));
    await userEvent.click(await screen.findByRole('button', { name: 'Verify with MFA' }));
    expect(await screen.findByText('Could not sign you out')).toBeInTheDocument();
    expect(screen.getByTestId('where')).toHaveTextContent('/portal');
  });
});

it('a session that ended on the Security page leads to sign-in instead of raw errors', async () => {
  let live = true;
  mockFetch([
    { path: '/api/auth/session', handler: () => (live ? session() : session({ user: null, isAdmin: false })) },
    {
      path: /^\/api\/auth\/(passkeys|mfa\/status|sso-link)$/,
      handler: () => {
        live = false;
        return unauthenticated();
      },
    },
    {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'u', email: 'a@x', displayName: 'A', groups: [], authStrength: 'mfa' },
        device: null,
        requiredActions: [],
      }),
    },
    { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
    { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
  ]);
  renderWithProviders(<App />, { route: '/portal/security' });
  expect(await screen.findByLabelText('Work email', undefined, { timeout: 5000 })).toBeInTheDocument();
});

it("the pop-up helper only opens web addresses (a blank window shares the console's origin)", () => {
  const fake = { closed: false, opener: null, location: { href: '' }, close: vi.fn() };
  vi.spyOn(window, 'open').mockReturnValue(fake as unknown as Window);
  for (const bad of ['javascript:alert(1)', 'data:text/html,x'])
    expect(() => openPendingWindow().go(bad)).toThrow(/not a web address/);
  expect(fake.location.href).toBe('');
});

it('a failed single sign-on link is explained even when there is no provider left to link', async () => {
  mockFetch([admin, { path: '/api/auth/sso-link', handler: () => ({ linked: null, providers: [] }) }]);
  renderWithProviders(<SsoLinkCard onReauth={() => undefined} />, { route: '/portal/security?sso_error=sso_expired' });
  expect(await screen.findByText(/It took too long/)).toBeInTheDocument();
});
