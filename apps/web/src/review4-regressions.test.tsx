/**
 * Regression suite for the fourth web-console review (WEB-1 … WEB-21). Each test asserts the FIXED
 * behaviour and is named after the finding it guards. Deferred by decision: WEB-14 (paging > 500
 * users), WEB-19 (auto-launch confirmation), and confirms for admin passkey / agent-delegation revoke.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { Providers } from './Providers';
import { LoginPage } from './pages/Login';
import { AcceptInvitePage } from './pages/AcceptInvite';
import AgentDetailPage from './pages/admin/AgentDetail';
import AuditPage from './pages/admin/Audit';
import AppDetailPage from './pages/admin/AppDetail';
import AppWizardPage from './pages/admin/AppWizard';
import ConnectorsPage from './pages/admin/Connectors';
import DeviceDetailPage from './pages/admin/DeviceDetail';
import OnboardingPage from './pages/admin/Onboarding';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import SettingsPage from './pages/admin/Settings';
import DeviceClaimPage from './pages/portal/DeviceClaim';
import PortalAgentsPage from './pages/portal/Agents';
import { MyDevicePage } from './pages/portal/MyDevice';
import { PortalLayout } from './layouts/PortalLayout';
import { AuthenticatorCard } from './components/AuthenticatorCard';
import { EditAppModal } from './components/EditAppModal';
import { ScimCard } from './components/ScimCard';
import { Modal } from './components/ui';
import { captureClaimToken } from './lib/mfaSetup';
import { openPendingWindow } from './lib/popup';
import { toDraft, validateDraft } from './lib/policyDraft';
import { safeNext } from './lib/session';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';
import type { AppDetail } from './lib/types';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  try {
    sessionStorage.clear();
  } catch {
    /* ignore */
  }
});
beforeEach(() => {
  window.history.replaceState(null, '', '/');
});

function Where() {
  const l = useLocation();
  return <p data-testid="where">{l.pathname + l.search}</p>;
}
const now = () => new Date().toISOString();

const agentPolicy = {
  id: 'pol_bot',
  name: 'Bot → tickets',
  description: '',
  effect: 'allow',
  mode: 'enforce',
  enabled: true,
  priority: 100,
  status: 'active',
  version: 3,
  summary: 'x',
  subjects: { agents: ['agt_1'] },
  targets: { applications: ['app_1'] },
  conditions: {
    apiRules: { methods: ['GET'], pathPrefixes: ['/api/tickets'] },
    sourceIpRanges: ['10.0.0.0/8'],
    delegatedOnly: true,
  },
  obligations: { requestsPerMinute: 60, logRequests: 'all' },
};
const agentDetail = (policies: unknown[] = []) => ({
  id: 'agt_1',
  name: 'Bot',
  description: '',
  kind: 'ai_agent',
  status: 'active',
  disabled_reason: null,
  token_ttl_seconds: 900,
  last_used_at: null,
  created_at: now(),
  credentials: [],
  delegations: [],
  policies,
  activity: [],
});

const app: AppDetail = {
  id: 'app_wiki',
  name: 'Team Wiki',
  description: '',
  app_type: 'web',
  environment: 'production',
  protocol: 'https',
  internal_host: 'wiki.corp.internal',
  internal_port: 443,
  public_alias: 'wiki',
  sensitivity: 'medium',
  connector_group_id: 'cg_hq',
  status: 'published',
  health_status: null,
  last_health_check_at: null,
  icon: '',
  owner_user_id: 'usr_carol',
  secret_version: 1,
  created_at: now(),
  updated_at: now(),
  owner_name: 'Carol',
  owner_email: 'carol@x',
  connector_group_name: 'HQ',
  connectors: [],
  connectorHealthy: true,
  policies: [],
  pendingPolicyRequests: [],
  canEdit: true,
  launchUrl: 'https://wiki.apps.example.com/',
};
const owner = user({
  id: 'usr_carol',
  roles: ['user', 'app_owner'],
  permissions: [
    'apps:read',
    'apps:write:owned',
    'audit:read:owned',
    'policies:read',
    'policies:request',
    'groups:read',
    'users:read',
    'connectors:read',
  ],
});
const forbidden = () =>
  json(403, { error: { code: 'FORBIDDEN', message: 'You do not have permission to perform this action.' } });

describe('review-4 regressions (web console)', () => {
  it('WEB-1: /login without ?org keeps the form usable and discovers the organization from the email', async () => {
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () => session({ user: null, isAdmin: false, demoMode: false, tenant: null }),
      },
      {
        path: '/api/auth/providers',
        handler: (c) =>
          c.url.includes('email=')
            ? {
                local: false,
                organization: { name: 'Acme', slug: 'acme' },
                providers: [{ id: 'idp_okta', name: 'Okta', kind: 'oidc', startUrl: '/api/auth/oidc/idp_okta/start' }],
              }
            : { local: false, providers: [], organizationRequired: true },
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
      </Routes>,
      { route: '/login' },
    );
    const email = await screen.findByLabelText(/work email/i);
    expect(screen.queryByText('Password sign-in is disabled')).toBeNull();
    await userEvent.type(email, 'jane@acme.example');
    await userEvent.tab();
    expect(await screen.findByRole('link', { name: /continue with okta/i })).toHaveAttribute(
      'href',
      '/api/auth/oidc/idp_okta/start',
    );
    expect(m.calls.some((c) => c.path === '/api/auth/providers' && c.url.includes('email=jane%40acme.example'))).toBe(
      true,
    );
  });

  it('WEB-2: a device claim token in the fragment survives the sign-in redirect and is redeemed afterwards', async () => {
    window.history.replaceState(null, '', '/portal/device/claim#dnbcl_abcdefghijklmnopqrstuvwxyz');
    captureClaimToken(); // what main.tsx does at page load
    expect(window.location.hash).toBe(''); // removed from the address bar
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        method: 'POST',
        path: '/api/portal/devices/claim',
        handler: () => ({ device: { id: 'dev_1', name: 'MacBook' } }),
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/portal/device/claim" element={<DeviceClaimPage />} />
      </Routes>,
      { route: '/portal/device/claim' },
    );
    expect(await screen.findByText(/This browser now belongs to "MacBook"/)).toBeInTheDocument();
    expect(m.find('POST', '/api/portal/devices/claim')[0]!.body).toEqual({ token: 'dnbcl_abcdefghijklmnopqrstuvwxyz' });
  });

  it('WEB-3: agent policies keep their agent fields; pausing a rule sends the full definition', async () => {
    const d = toDraft(agentPolicy as never);
    expect(d.subjects).toEqual({ agents: ['agt_1'] });
    expect(d.conditions).toMatchObject({
      apiRules: agentPolicy.conditions.apiRules,
      sourceIpRanges: ['10.0.0.0/8'],
      delegatedOnly: true,
    });
    expect(d.obligations).toEqual({ requestsPerMinute: 60, logRequests: 'all' });
    expect(validateDraft(d).subjects).toBeUndefined();

    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/agents/agt_1',
        handler: () =>
          agentDetail([{ id: 'pol_bot', name: 'Bot → tickets', effect: 'allow', enabled: true, description: 'x' }]),
      },
      { path: '/api/policies/pol_bot', handler: () => agentPolicy },
      { method: 'PATCH', path: '/api/policies/pol_bot', handler: () => ({ ok: true, version: 4 }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
      </Routes>,
      { route: '/admin/agents/agt_1' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Pause' }));
    await waitFor(() => expect(m.find('PATCH', '/api/policies/pol_bot')).toHaveLength(1));
    const body = m.find('PATCH', '/api/policies/pol_bot')[0]!.body as Record<string, unknown>;
    expect(body).toMatchObject({
      enabled: false,
      subjects: { agents: ['agt_1'] },
      conditions: {
        apiRules: { methods: ['GET'], pathPrefixes: ['/api/tickets'] },
        sourceIpRanges: ['10.0.0.0/8'],
        delegatedOnly: true,
      },
      obligations: { requestsPerMinute: 60 },
    });
  });

  it('WEB-3: the people policy builder does not open an agent rule for editing', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/policies/pol_bot', handler: () => agentPolicy },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      { path: '/api/apps', handler: () => ({ items: [] }) },
      { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
      { path: '/api/policies/templates', handler: () => ({ items: [] }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/policies/:id" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/admin/policies/pol_bot' },
    );
    expect(await screen.findByText('This is an AI agent access rule')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open the agent' })).toHaveAttribute('href', '/admin/agents/agt_1');
    expect(screen.queryByRole('button', { name: /save changes/i })).toBeNull();
  });

  it('WEB-4: an agent rule with no HTTP method is refused before it is sent', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/agents/agt_1', handler: () => agentDetail() },
      {
        path: '/api/apps',
        handler: () => ({ items: [{ id: 'app_1', name: 'Tickets', sensitivity: 'medium', app_type: 'web' }] }),
      },
      { method: 'POST', path: '/api/policies', handler: () => json(201, { id: 'pol_x' }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
      </Routes>,
      { route: '/admin/agents/agt_1' },
    );
    await userEvent.click(await screen.findByRole('button', { name: /give access/i }));
    await userEvent.click(await screen.findByRole('checkbox', { name: /Tickets/ }));
    await userEvent.click(screen.getByRole('checkbox', { name: 'GET' }));
    await userEvent.click(screen.getByRole('button', { name: /create rule/i }));
    expect(await screen.findByText('Choose at least one HTTP method.')).toBeInTheDocument();
    expect(m.find('POST', '/api/policies')).toHaveLength(0);
  });

  it("WEB-5: an app owner's audit view does not load the SIEM streaming panel", async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: owner }) },
      { path: '/api/audit', handler: () => ({ items: [], nextCursor: null }) },
      { path: '/api/audit/sinks', handler: forbidden },
      { path: '/api/audit/anchors', handler: forbidden },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/audit" element={<AuditPage />} />
      </Routes>,
      { route: '/admin/audit' },
    );
    expect(await screen.findByText('No audit events yet')).toBeInTheDocument();
    expect(m.find('GET', '/api/audit/sinks')).toHaveLength(0);
    expect(m.find('GET', '/api/audit/anchors')).toHaveLength(0);
    expect(screen.queryByText(/do not have permission/i)).toBeNull();
  });

  const portalRoutes = (demo: boolean) => [
    { path: '/api/auth/session', handler: () => session({ demoMode: demo }) },
    {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'u', email: 'a@x', displayName: 'A', groups: [], authStrength: 'mfa' },
        device: {
          id: 'dev_1',
          name: 'MacBook',
          osType: 'macos',
          osVersion: '26.1',
          managed: true,
          posture: 'healthy',
          failedChecks: [],
          lastCheckinAt: now(),
          checks: [],
        },
        requiredActions: [],
      }),
    },
    {
      path: '/api/portal/devices',
      handler: () => ({
        items: [
          {
            id: 'dev_1',
            name: 'MacBook',
            os_type: 'macos',
            os_version: '26.1',
            managed: true,
            disk_encrypted: true,
            edr_running: true,
            firewall_enabled: true,
            posture_status: 'healthy',
            failed_checks: [],
            last_checkin_at: now(),
            current: false,
          },
        ],
      }),
    },
  ];
  const renderMyDevice = () =>
    renderWithProviders(
      <Routes>
        <Route path="/portal" element={<PortalLayout />}>
          <Route path="device" element={<MyDevicePage />} />
        </Route>
      </Routes>,
      { route: '/portal/device' },
    );

  it('WEB-6: the device bound to this browser (per /portal/me) is "This browser", never offered for re-registration', async () => {
    mockFetch(portalRoutes(true));
    renderMyDevice();
    // Even if /api/portal/devices did not flag it (the API now compares the browser credential too),
    // the device /api/portal/me resolves for this browser is treated as this browser's device.
    expect(await screen.findByRole('button', { name: /Report facts & re-check/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Register this device' })).toBeNull();
  });

  it('WEB-7: outside demo mode there is no browser self-reporting form or failing re-check button', async () => {
    mockFetch(portalRoutes(false));
    renderMyDevice();
    expect(await screen.findByText(/dnb-agent checkin/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /re-check posture/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Register this device|Report facts/ })).toBeNull();
    expect(screen.getByText('Install the device agent')).toBeInTheDocument();
  });

  it("enrolling: the command to start the agent; through the agent's link, a code for that agent only", async () => {
    const challenge = 'B'.repeat(43);
    const m = mockFetch([
      ...portalRoutes(false),
      {
        path: '/api/portal/devices/enroll-command',
        handler: () => ({
          linux: 'sudo /usr/local/bin/dnb-agent enroll --url https://dnb.example',
          macos: 'sudo /Library/PrivilegedHelperTools/dnb-agent enroll --url https://dnb.example',
        }),
      },
      {
        method: 'POST',
        path: '/api/portal/devices/enrollments',
        handler: () => json(201, { id: 'den_1', code: 'Q4MZD-7KXWA', expiresInSeconds: 600 }),
      },
      { path: '/api/portal/devices/enrollments/den_1', handler: () => ({ status: 'pending' }) },
    ]);
    const { unmount } = renderMyDevice();
    expect(
      await screen.findByText('sudo /usr/local/bin/dnb-agent enroll --url https://dnb.example'),
    ).toBeInTheDocument();
    expect(m.find('POST', '/api/portal/devices/enrollments')).toHaveLength(0); // nothing issued without the agent's link
    unmount();
    renderWithProviders(
      <Routes>
        <Route path="/portal" element={<PortalLayout />}>
          <Route path="device" element={<MyDevicePage />} />
        </Route>
      </Routes>,
      { route: `/portal/device?enroll=${challenge}` },
    );
    expect(await screen.findByText('Q4MZD-7KXWA')).toBeInTheDocument();
    expect(screen.getByText(/Only into the agent you started yourself/)).toBeInTheDocument();
    expect(m.find('POST', '/api/portal/devices/enrollments')[0]?.body).toEqual({ challenge });
  });

  it("enrolling: says when the agent has enrolled, and refuses a link that is not an agent's", async () => {
    mockFetch([
      ...portalRoutes(false),
      {
        path: '/api/portal/devices/enroll-command',
        handler: () => ({
          linux: 'sudo /usr/local/bin/dnb-agent enroll --url https://dnb.example',
          macos: 'sudo /Library/PrivilegedHelperTools/dnb-agent enroll --url https://dnb.example',
        }),
      },
      {
        method: 'POST',
        path: '/api/portal/devices/enrollments',
        handler: () => json(201, { id: 'den_2', code: 'Q4MZD-7KXWA', expiresInSeconds: 600 }),
      },
      {
        path: '/api/portal/devices/enrollments/den_2',
        handler: () => ({ status: 'completed', claimed: false, device: { id: 'dev_x', name: 'Work laptop' } }),
      },
    ]);
    const { unmount } = renderWithProviders(
      <Routes>
        <Route path="/portal" element={<PortalLayout />}>
          <Route path="device" element={<MyDevicePage />} />
        </Route>
      </Routes>,
      { route: `/portal/device?enroll=${'C'.repeat(43)}` },
    );
    expect(await screen.findByText('Q4MZD-7KXWA')).toBeInTheDocument();
    expect(await screen.findByText('Enrolled', {}, { timeout: 5000 })).toBeInTheDocument(); // the page polls every 3 s
    unmount();
    renderWithProviders(
      <Routes>
        <Route path="/portal" element={<PortalLayout />}>
          <Route path="device" element={<MyDevicePage />} />
        </Route>
      </Routes>,
      { route: '/portal/device?enroll=<script>' },
    );
    expect(await screen.findByText(/not a device agent link/)).toBeInTheDocument();
  }, 10_000);

  it('WEB-8: test-login pop-ups are opened during the click and fall back cleanly when blocked', () => {
    const fake = { closed: false, opener: {} as unknown, location: { href: '' }, close: vi.fn() };
    const open = vi.spyOn(window, 'open').mockReturnValue(fake as unknown as Window);
    const w = openPendingWindow();
    expect(open).toHaveBeenCalledWith('about:blank', '_blank'); // synchronously, inside the user gesture
    expect(fake.opener).toBeNull();
    expect(w.go('/api/auth/oidc/idp_1/start?test=1')).toBe(true);
    expect(fake.location.href).toBe(`${window.location.origin}/api/auth/oidc/idp_1/start?test=1`);
    open.mockReturnValue(null);
    expect(openPendingWindow().go('/x')).toBe(false); // blocked → caller shows a link / navigates
  });

  it('WEB-9: a transient error keeps the MFA setup link; only a refused link is discarded', async () => {
    sessionStorage.setItem('dnb_mfa_setup', 'dnbms_abcdefghijklmnop');
    let mode: 'rate' | 'refused' = 'rate';
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/auth/mfa/status', handler: () => ({ enrolled: false, available: true, needsSetupLink: true }) },
      {
        method: 'POST',
        path: '/api/auth/mfa/enroll',
        handler: () =>
          mode === 'rate'
            ? json(429, { error: { code: 'RATE_LIMITED', message: 'Too many requests.' } })
            : json(403, {
                error: {
                  code: 'FORBIDDEN',
                  message: 'This setup link is invalid, already used or expired.',
                  details: { reason: 'MFA_SETUP_LINK_REQUIRED' },
                },
              }),
      },
    ]);
    renderWithProviders(<AuthenticatorCard onReauth={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: /set up authenticator app/i }));
    await waitFor(() => expect(screen.getAllByText(/Too many requests/).length).toBeGreaterThan(0));
    expect(sessionStorage.getItem('dnb_mfa_setup')).toBe('dnbms_abcdefghijklmnop');
    mode = 'refused';
    await userEvent.click(await screen.findByRole('button', { name: /set up authenticator app/i }));
    await waitFor(() => expect(sessionStorage.getItem('dnb_mfa_setup')).toBeNull());
  });

  it('WEB-10: the one-time signing secret from app creation is shown once on the app page', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/apps/app_wiki', handler: () => ({ ...app, status: 'draft' }) },
    ]);
    render(
      <MemoryRouter
        initialEntries={[{ pathname: '/admin/apps/app_wiki', state: { signingSecret: 'sig_secret_value_123' } }]}
      >
        <Providers>
          <Routes>
            <Route path="/admin/apps/:id" element={<AppDetailPage />} />
          </Routes>
        </Providers>
      </MemoryRouter>,
    );
    expect(await screen.findByText('Signing secret (v1)')).toBeInTheDocument();
    expect(screen.getByText('sig_secret_value_123')).toBeInTheDocument();
  });

  it('WEB-11: retrying Publish after a failure does not create a second access policy', async () => {
    let publishFails = true;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/users',
        handler: () => ({
          items: [
            {
              id: 'usr_admin',
              email: 'a@x',
              display_name: 'Ada Admin',
              status: 'active',
              groups: [],
              roles: [],
              device_count: 0,
            },
          ],
          total: 1,
        }),
      },
      {
        path: '/api/connector-groups',
        handler: () => ({
          items: [
            {
              id: 'cg_hq',
              name: 'HQ',
              description: '',
              location: '',
              created_at: '',
              enroll_token_expires_at: null,
              connectors: [],
              app_count: 0,
              health: 'healthy',
            },
          ],
        }),
      },
      {
        path: '/api/groups',
        handler: () => ({
          items: [
            { id: 'grp_eng', name: 'Engineering', description: '', source: 'local', created_at: '', member_count: 2 },
          ],
        }),
      },
      { method: 'POST', path: '/api/apps', handler: () => json(201, { id: 'app_new', signingSecret: 's3cret' }) },
      { method: 'POST', path: '/api/policies', handler: () => json(201, { id: 'pol_new' }) },
      {
        method: 'POST',
        path: '/api/apps/app_new/publish',
        handler: () => (publishFails ? json(500, { error: { code: 'INTERNAL', message: 'boom' } }) : { ok: true }),
      },
    ]);
    const u = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/" element={<AppWizardPage />} />
        <Route path="/admin/apps/:id" element={<Where />} />
      </Routes>,
    );
    await u.click(await screen.findByRole('radio', { name: /Web app/ }));
    await u.type(screen.getByLabelText(/Application name/), 'Wiki');
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    await u.type(await screen.findByLabelText(/Internal hostname/), 'wiki.corp.internal');
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    await u.click(await screen.findByRole('button', { name: /Continue/ })); // owner
    await u.click(await screen.findByRole('radio', { name: /Low/ }));
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    await u.click(await screen.findByRole('radio', { name: /HQ/ }));
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    await u.click(await screen.findByRole('checkbox', { name: /Engineering/ }));
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    await u.click(await screen.findByRole('button', { name: /Skip test/ }));
    await u.click(await screen.findByRole('button', { name: /^Publish$/ }));
    expect(await screen.findByText('boom')).toBeInTheDocument();
    publishFails = false;
    await u.click(screen.getByRole('button', { name: /^Publish$/ }));
    expect(await screen.findByTestId('where')).toHaveTextContent('/admin/apps/app_new');
    expect(m.find('POST', '/api/policies')).toHaveLength(1);
    expect(m.find('POST', '/api/apps')).toHaveLength(1);
  });

  it('WEB-12: an app owner cannot edit the locked fields of a live app', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: owner }) },
      {
        path: '/api/connector-groups',
        handler: () => ({ items: [{ id: 'cg_hq', name: 'HQ', health: 'healthy', connectors: [] }] }),
      },
    ]);
    renderWithProviders(<EditAppModal app={app} open onClose={() => {}} onSaved={() => {}} />);
    expect(await screen.findByLabelText(/Internal host/)).toBeDisabled();
    expect(screen.getByLabelText(/^Port/)).toBeDisabled();
    expect(screen.getByLabelText(/Sensitivity/)).toBeDisabled();
    expect(screen.getByLabelText(/Connector group/)).toBeDisabled();
    expect(screen.getByLabelText(/^Name/)).toBeEnabled();
  });

  it('WEB-13: revoking a device certificate and a delegation both ask for confirmation first', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/devices/dev_1',
        handler: () => ({
          id: 'dev_1',
          name: 'MacBook',
          ownership: 'corporate',
          managed: true,
          os_type: 'macos',
          os_version: '26',
          disk_encrypted: true,
          edr_running: true,
          firewall_enabled: true,
          posture_status: 'healthy',
          failed_checks: [],
          last_checkin_at: now(),
          created_at: now(),
          cert_fingerprint: 'ab',
          cert_not_after: '2099-01-01T00:00:00Z',
          history: [],
        }),
      },
      { method: 'POST', path: '/api/devices/dev_1/revoke-certificate', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/devices/:id" element={<DeviceDetailPage />} />
      </Routes>,
      { route: '/admin/devices/dev_1' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke certificate' }));
    expect(await screen.findByRole('dialog', { name: /Revoke the device certificate/ })).toBeInTheDocument();
    expect(m.find('POST', '/api/devices/dev_1/revoke-certificate')).toHaveLength(0);

    vi.unstubAllGlobals();
    const m2 = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/portal/agents',
        handler: () => ({
          agents: [],
          delegations: [
            {
              id: 'dlg_1',
              agent_id: 'agt_1',
              agent_name: 'Bot',
              applications: [],
              actions: ['read'],
              note: '',
              created_at: now(),
              expires_at: '2099-01-01T00:00:00Z',
              revoked_at: null,
            },
          ],
        }),
      },
      { path: '/api/portal/apps', handler: () => ({ items: [] }) },
      { method: 'DELETE', path: '/api/portal/delegations/dlg_1', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<PortalAgentsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke' }));
    expect(await screen.findByRole('dialog', { name: /Revoke Bot's access/ })).toBeInTheDocument();
    expect(m2.find('DELETE', '/api/portal/delegations/dlg_1')).toHaveLength(0);
  });

  it('WEB-15: the onboarding organization domain explains how email sign-in really works', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/onboarding',
        handler: () => ({
          steps: [
            {
              key: 'organization',
              title: 'Create your organization',
              description: '',
              href: '/admin/onboarding/organization',
              help: '',
              status: 'todo',
              automatic: false,
            },
          ],
          completed: 0,
          total: 1,
          percent: 0,
          nextStep: 'organization',
          organization: null,
        }),
      },
    ]);
    renderWithProviders(<OnboardingPage />);
    expect(await screen.findByText(/verify the domain in Settings → Email domains/)).toBeInTheDocument();
  });

  it('WEB-16: retrying the connector install command reuses the group it already created', async () => {
    let tokenFails = true;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/connector-groups', handler: () => ({ items: [] }) },
      { method: 'POST', path: '/api/connector-groups', handler: () => json(201, { id: 'cg_new' }) },
      {
        method: 'POST',
        path: '/api/connector-groups/cg_new/enrollment-token',
        handler: () =>
          tokenFails
            ? json(500, { error: { code: 'INTERNAL', message: 'boom' } })
            : {
                token: 't',
                expiresInMinutes: 60,
                docker: 'docker run x',
                kubernetes: 'k',
                helm: 'h',
                local: 'l',
                networkRequirements: [],
              },
      },
    ]);
    renderWithProviders(<ConnectorsPage />);
    await userEvent.click((await screen.findAllByRole('button', { name: 'Deploy connector' }))[0]!);
    await userEvent.type(await screen.findByLabelText(/Group name/), 'HQ');
    await userEvent.click(screen.getByRole('button', { name: /Generate install command/ }));
    await waitFor(() => expect(m.find('POST', '/api/connector-groups/cg_new/enrollment-token')).toHaveLength(1));
    tokenFails = false;
    await userEvent.click(screen.getByRole('button', { name: /Generate install command/ }));
    await waitFor(() => expect(m.find('POST', '/api/connector-groups/cg_new/enrollment-token')).toHaveLength(2));
    expect(m.find('POST', '/api/connector-groups')).toHaveLength(1);
  });

  it('a connector without a target list of its own is marked, one with a list is not', async () => {
    const con = (id: string, metrics: object) => ({
      id,
      name: id,
      status: 'healthy',
      version: '0.1.0',
      hostname: `host-${id}`,
      last_heartbeat_at: null,
      metrics,
    });
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/connector-groups',
        handler: () => ({
          items: [
            {
              id: 'cg',
              name: 'HQ',
              description: '',
              location: '',
              created_at: '2026-01-01T00:00:00Z',
              enroll_token_expires_at: null,
              app_count: 0,
              health: 'healthy',
              connectors: [con('open', { ownList: 0 }), con('listed', { ownList: 3 })],
            },
          ],
        }),
      },
    ]);
    renderWithProviders(<ConnectorsPage />);
    expect((await screen.findByText('host-open')).textContent).toContain('No target list of its own');
    expect(screen.getByText('host-listed').textContent).not.toContain('No target list');
  });

  it('WEB-17: a SCIM token can be bound to an identity provider', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/scim-tokens', handler: () => ({ baseUrl: 'https://x/scim/v2', items: [] }) },
      { path: '/api/identity-providers', handler: () => ({ items: [{ id: 'idp_okta', name: 'Okta' }] }) },
      {
        method: 'POST',
        path: '/api/scim-tokens',
        handler: () => json(201, { token: 'dnbscim_x', baseUrl: 'https://x/scim/v2' }),
      },
    ]);
    renderWithProviders(<ScimCard canWrite />);
    await userEvent.click(await screen.findByRole('button', { name: /New SCIM token/ }));
    await userEvent.type(screen.getByLabelText(/^Name/), 'Okta prod');
    await waitFor(() => expect(screen.getByRole('option', { name: 'Okta' })).toBeInTheDocument());
    await userEvent.selectOptions(screen.getByLabelText(/Identity provider/), 'idp_okta');
    await userEvent.click(screen.getByRole('button', { name: 'Create token' }));
    await waitFor(() => expect(m.find('POST', '/api/scim-tokens')).toHaveLength(1));
    expect(m.find('POST', '/api/scim-tokens')[0]!.body).toEqual({ name: 'Okta prod', idpId: 'idp_okta' });
  });

  it('WEB-18: a non-dismissible modal cannot be closed with its close button', async () => {
    const onClose = vi.fn();
    renderWithProviders(
      <Modal open onClose={onClose} title="Busy" dismissible={false}>
        x
      </Modal>,
    );
    const close = screen.getByRole('button', { name: 'Close dialog' });
    expect(close).toBeDisabled();
    await userEvent.click(close);
    expect(onClose).not.toHaveBeenCalled();
  });

  it('WEB-20: a half-applied settings save says exactly what was saved', async () => {
    const settings = {
      tenant: { name: 'Acme', slug: 'acme' },
      mtlsConfigured: false,
      session: { ttlMinutes: 480, idleMinutes: 30, accessSessionMinutes: 60 },
      settings: {
        enforceGuardrails: true,
        supportContact: 'it@acme.example',
        localLoginEnabled: true,
        guardrails: {},
        posture: {
          requireManaged: false,
          requireDiskEncryption: true,
          requireEdr: false,
          requireFirewall: false,
          maxCheckinAgeMinutes: 60,
          minOsVersions: {},
        },
      },
    };
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/settings', handler: () => settings },
      {
        path: '/api/onboarding',
        handler: () => ({
          steps: [],
          completed: 0,
          total: 0,
          percent: 0,
          nextStep: null,
          organization: { name: 'Acme', domain: null },
        }),
      },
      { path: '/api/settings/domains', handler: () => ({ items: [] }) },
      {
        path: '/api/settings/encryption',
        handler: () => ({ provider: 'local', activeVersion: 1, activeSince: now(), history: [] }),
      },
      { method: 'PUT', path: '/api/onboarding/organization', handler: () => ({ ok: true }) },
      {
        method: 'PATCH',
        path: '/api/settings',
        handler: () => json(400, { error: { code: 'VALIDATION_FAILED', message: 'Support contact is invalid.' } }),
      },
    ]);
    renderWithProviders(<SettingsPage />);
    const name = await screen.findByLabelText('Organization name');
    await userEvent.clear(name);
    await userEvent.type(name, 'Acme Corp');
    await userEvent.type(screen.getByLabelText('Support contact'), 'x');
    await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
    await userEvent.click(await screen.findByRole('button', { name: /Apply 2 change/ }));
    expect(
      await screen.findByText(
        /organization name was saved, but the other settings were not: Support contact is invalid/,
      ),
    ).toBeInTheDocument();
  });

  it('clearing a minimum OS version sends "0" (no minimum) so the default does not come back', async () => {
    const settings = {
      tenant: { name: 'Acme', slug: 'acme' },
      mtlsConfigured: false,
      session: { ttlMinutes: 480, idleMinutes: 30, accessSessionMinutes: 60 },
      settings: {
        enforceGuardrails: true,
        supportContact: 'it@acme.example',
        localLoginEnabled: true,
        guardrails: {},
        posture: {
          requireManaged: false,
          requireDiskEncryption: true,
          requireEdr: false,
          requireFirewall: false,
          maxCheckinAgeMinutes: 60,
          minOsVersions: { macos: '14.0', linux: '0' },
        },
      },
    };
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/settings', handler: () => settings },
      {
        path: '/api/onboarding',
        handler: () => ({
          steps: [],
          completed: 0,
          total: 0,
          percent: 0,
          nextStep: null,
          organization: { name: 'Acme', domain: null },
        }),
      },
      { path: '/api/settings/domains', handler: () => ({ items: [] }) },
      {
        path: '/api/settings/encryption',
        handler: () => ({ provider: 'local', activeVersion: 1, activeSince: now(), history: [] }),
      },
      { method: 'PATCH', path: '/api/settings', handler: () => ({ ok: true, devicesRechecked: 3 }) },
    ]);
    renderWithProviders(<SettingsPage />);
    const macos = await screen.findByLabelText('macOS');
    expect(screen.getByLabelText('Linux')).toHaveValue(''); // "0" = no minimum, shown empty
    await userEvent.clear(macos);
    await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
    await userEvent.click(await screen.findByRole('button', { name: /Apply 1 change/ }));
    await waitFor(() => expect(m.find('PATCH', '/api/settings')).toHaveLength(1));
    const body = m.find('PATCH', '/api/settings')[0]!.body as { posture: { minOsVersions: Record<string, string> } };
    expect(body.posture.minOsVersions).toEqual({ macos: '0' });
    expect(Object.keys(body.posture)).toEqual(['minOsVersions']);
  });

  it('settings save sends the posture profile only when it changed (a profile change re-checks every device)', async () => {
    const settings = {
      tenant: { name: 'Acme', slug: 'acme' },
      mtlsConfigured: false,
      session: { ttlMinutes: 480, idleMinutes: 30, accessSessionMinutes: 60 },
      settings: {
        enforceGuardrails: true,
        supportContact: 'it@acme.example',
        localLoginEnabled: true,
        guardrails: {},
        posture: {
          requireManaged: false,
          requireDiskEncryption: true,
          requireEdr: false,
          requireFirewall: false,
          maxCheckinAgeMinutes: 60,
          minOsVersions: { macos: '14.0' },
        },
      },
    };
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/settings', handler: () => settings },
      {
        path: '/api/onboarding',
        handler: () => ({
          steps: [],
          completed: 0,
          total: 0,
          percent: 0,
          nextStep: null,
          organization: { name: 'Acme', domain: null },
        }),
      },
      { path: '/api/settings/domains', handler: () => ({ items: [] }) },
      {
        path: '/api/settings/encryption',
        handler: () => ({ provider: 'local', activeVersion: 1, activeSince: now(), history: [] }),
      },
      { method: 'PATCH', path: '/api/settings', handler: () => ({ ok: true, devicesRechecked: 0 }) },
    ]);
    renderWithProviders(<SettingsPage />);
    const contact = await screen.findByLabelText('Support contact');
    await userEvent.clear(contact);
    await userEvent.type(contact, 'helpdesk@acme.example');
    await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
    await userEvent.click(await screen.findByRole('button', { name: /Apply 1 change/ }));
    await waitFor(() => expect(m.find('PATCH', '/api/settings')).toHaveLength(1));
    const body = m.find('PATCH', '/api/settings')[0]!.body as Record<string, unknown>;
    expect(body.supportContact).toBe('helpdesk@acme.example');
    expect(Object.keys(body)).toEqual(['supportContact']); // nothing else: someone else may have changed it meanwhile
  });

  it('WEB-21: time-window hours are clamped to whole hours in range', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/groups', handler: () => ({ items: [] }) },
      { path: '/api/apps', handler: () => ({ items: [] }) },
      { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
      { path: '/api/policies/templates', handler: () => ({ items: [] }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/policies/new" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/admin/policies/new' },
    );
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Only during business hours' }));
    const from = screen.getByLabelText('From hour');
    await userEvent.clear(from);
    await userEvent.type(from, '30');
    expect(from).toHaveValue(23);
    const until = screen.getByLabelText('Until hour');
    await userEvent.clear(until);
    expect(until).toHaveValue(1);
  });

  it('safeNext: normalisation can never produce a protocol-relative redirect', () => {
    expect(safeNext('/.//evil.com')).toBeNull();
    expect(safeNext('/portal/security?welcome=1')).toBe('/portal/security?welcome=1');
    expect(safeNext('//evil.com')).toBeNull();
  });

  it('accept-invite in an SSO-only organization lands on sign-in with an "account ready" notice', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false }) },
      {
        path: '/api/auth/providers',
        handler: () => ({ local: false, organization: { name: 'Acme', slug: 'acme' }, providers: [] }),
      },
      { method: 'POST', path: '/api/auth/accept-invite', handler: () => ({ ok: true, ssoRequired: true }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/accept-invite" element={<AcceptInvitePage />} />
        <Route path="/login" element={<LoginPage />} />
      </Routes>,
      { route: '/accept-invite?token=inv_abcdefghijklmnopqrstu' },
    );
    await userEvent.type(await screen.findByLabelText(/^Password/), 'correct horse battery');
    await userEvent.type(screen.getByLabelText(/Confirm password/), 'correct horse battery');
    await userEvent.click(screen.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByText('Your account is ready')).toBeInTheDocument();
  });

  it('reads the invitation token from the URL fragment and removes it from the address bar', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false }) },
      { method: 'POST', path: '/api/auth/accept-invite', handler: () => ({ ok: true, ssoRequired: true }) },
      {
        path: '/api/auth/providers',
        handler: () => ({ local: false, organization: { name: 'Acme', slug: 'acme' }, providers: [] }),
      },
    ]);
    window.history.replaceState(null, '', '/accept-invite#token=inv_fragmenttokenabcdefghij');
    renderWithProviders(
      <Routes>
        <Route path="/accept-invite" element={<AcceptInvitePage />} />
        <Route path="/login" element={<LoginPage />} />
      </Routes>,
      { route: '/accept-invite' },
    );
    await waitFor(() => expect(window.location.hash).toBe(''));
    await userEvent.type(await screen.findByLabelText(/^Password/), 'correct horse battery');
    await userEvent.type(screen.getByLabelText(/Confirm password/), 'correct horse battery');
    await userEvent.click(screen.getByRole('button', { name: 'Create account' }));
    await screen.findByText('Your account is ready');
    expect((m.find('POST', '/api/auth/accept-invite')[0]!.body as { token: string }).token).toBe(
      'inv_fragmenttokenabcdefghij',
    );
  });
});
