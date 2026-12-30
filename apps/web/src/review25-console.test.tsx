/** Console and portal pages: fixes of the second review of 2026-12-24. */
import { afterEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { POLICY_TEMPLATES } from '@dnb/policy';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';
import type { IdpRow } from './lib/types';
import { emptyDraft, validateDraft } from './lib/policyDraft';
import { EditIdpModal } from './components/EditIdpModal';
import { IntegrationsCard } from './components/IntegrationsCard';
import AppWizardPage from './pages/admin/AppWizard';
import IdpDetailPage from './pages/admin/IdpDetail';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import SecurityPage from './pages/portal/Security';
afterEach(() => vi.unstubAllGlobals());
const S = { path: '/api/auth/session', handler: () => session() };

const idp = (o: Partial<IdpRow> = {}) =>
  ({
    id: 'idp_1',
    name: 'Google',
    kind: 'oidc',
    issuer_url: 'https://accounts.google.com',
    client_id: 'old',
    has_client_secret: true,
    scopes: 'openid email',
    enabled: true,
    is_system: false,
    trust_mfa: true,
    claim_mappings: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' },
    group_mappings: [],
    last_test_at: '2026-12-25T10:00:00Z',
    last_test_result: { ok: true },
    allowed_domains: [],
    ...o,
  }) as unknown as IdpRow;

it('another client ID: "second factor" is shown as it will be saved, and can be confirmed again', async () => {
  const m = mockFetch([
    S,
    { method: 'PATCH', path: '/api/identity-providers/idp_1', handler: () => ({ retestRequired: true }) },
  ]);
  const u = userEvent.setup();
  renderWithProviders(<EditIdpModal idp={idp()} groups={[]} open onClose={() => {}} onSaved={() => {}} />);
  const box = await screen.findByRole('checkbox', { name: /used a second factor/ });
  expect(box).toBeChecked();
  const id = screen.getByLabelText(/Client ID/);
  await u.type(id, 'x');
  expect(box).not.toBeChecked();
  expect(screen.getByText('Confirm this again for the new connection')).toBeInTheDocument();
  await u.clear(id);
  await u.type(id, 'old');
  expect(box).toBeChecked(); // changed back: as it was
  await u.type(id, '2');
  const save = screen.getByRole('button', { name: /Save/ });
  await u.click(save);
  await waitFor(() => expect(m.find('PATCH', '/api/identity-providers/idp_1')).toHaveLength(1));
  expect(m.find('PATCH', '/api/identity-providers/idp_1')[0]!.body).toEqual({ clientId: 'old2', trustMfa: false });
  await u.click(box);
  expect(box).toBeChecked();
  await u.click(save);
  await waitFor(() => expect(m.find('PATCH', '/api/identity-providers/idp_1')).toHaveLength(2));
  expect(m.find('PATCH', '/api/identity-providers/idp_1')[1]!.body).toEqual({ clientId: 'old2', trustMfa: true });
}, 20000);

it('another client ID at Entra ID says that people are linked again', async () => {
  mockFetch([S]);
  renderWithProviders(
    <EditIdpModal
      idp={idp({ issuer_url: 'https://login.microsoftonline.com/x/v2.0', trust_mfa: false } as never)}
      groups={[]}
      open
      onClose={() => {}}
      onSaved={() => {}}
    />,
  );
  await userEvent.type(await screen.findByLabelText(/Client ID/), 'x');
  expect(screen.getByText(/link to this provider ends/)).toBeInTheDocument();
}, 20000);

it("a provider that doesn't confirm addresses: its page says that first sign-ins are refused", async () => {
  mockFetch([
    S,
    { path: '/api/groups', handler: () => ({ items: [] }) },
    {
      path: /\/api\/identity-providers/,
      handler: () => ({
        ...idp({ last_test_result: { ok: true, note: 'The provider did not confirm this email address.' } }),
        items: [idp({ last_test_result: { ok: true, note: 'The provider did not confirm this email address.' } })],
      }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/identity-providers/:id" element={<IdpDetailPage />} />
    </Routes>,
    { route: '/admin/identity-providers/idp_1' },
  );
  expect(await screen.findByText('First sign-ins are refused')).toBeInTheDocument();
}, 20000);

it('deleting an integration says that its verdicts end', async () => {
  mockFetch([
    S,
    {
      path: '/api/integrations',
      handler: () => ({
        items: [
          {
            id: 'int_1',
            name: 'Intune',
            kind: 'mdm',
            vendor: 'intune',
            created_at: '2026-12-01T00:00:00Z',
            enabled: true,
          },
        ],
        vendors: {},
      }),
    },
  ]);
  renderWithProviders(<IntegrationsCard canWrite />);
  await userEvent.click(await screen.findByRole('button', { name: /Delete|Remove/ }));
  expect(
    within(await screen.findByRole('dialog')).getByText(/no longer counts.*may get access again/),
  ).toBeInTheDocument();
}, 20000);

it('a country that is none is named before anything is sent', () => {
  const d = { ...emptyDraft(), name: 'P', subjects: { everyone: true }, targets: { all: true } };
  expect(
    validateDraft({ ...d, conditions: { allowedCountries: ['UK', 'DE'] } })['conditions.allowedCountries'],
  ).toMatch(/^UK \(write GB\): not a country/);
  expect(
    validateDraft({ ...d, conditions: { blockedCountries: ['EU', 'ZZ'] } })['conditions.blockedCountries'],
  ).toMatch(/name the countries.*ZZ/);
  expect(validateDraft({ ...d, conditions: { allowedCountries: ['GB', 'IN'], blockedCountries: ['KP'] } })).toEqual({});
});

it('an error of the API about one entry of a list is shown at its field', async () => {
  const m = mockFetch([
    S,
    { path: '/api/groups', handler: () => ({ items: [{ id: 'grp_eng', name: 'Engineering', member_count: 2 }] }) },
    {
      path: '/api/apps',
      handler: () => ({ items: [{ id: 'app_g', name: 'GitLab', status: 'published', sensitivity: 'high' }] }),
    },
    { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
    { path: '/api/policies/templates', handler: () => ({ items: POLICY_TEMPLATES }) },
    {
      method: 'POST',
      path: '/api/policies',
      handler: () =>
        json(400, {
          error: {
            code: 'VALIDATION_FAILED',
            message: 'Some fields are missing or invalid.',
            details: {
              fields: [{ path: 'conditions.allowedCountries.0', message: 'Not a country code (from the server)' }],
            },
          },
        }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/policies/new" element={<PolicyBuilderPage />} />
    </Routes>,
    { route: '/admin/policies/new' },
  );
  await userEvent.type(await screen.findByLabelText(/^Name/), 'P');
  await userEvent.click(await screen.findByRole('checkbox', { name: /Engineering/ }));
  await userEvent.click(await screen.findByRole('checkbox', { name: /GitLab/ }));
  await userEvent.click(screen.getByRole('button', { name: 'Create policy' }));
  await waitFor(() => expect(m.find('POST', '/api/policies')).toHaveLength(1));
  expect(await screen.findByText('Not a country code (from the server)')).toBeInTheDocument();
}, 30000);

it('an owner whose request was withdrawn can go on in the app wizard', async () => {
  let publishes = 0;
  let n = 0;
  const owner = session({
    user: user({
      id: 'usr_carol',
      roles: ['user', 'app_owner'],
      permissions: [
        'apps:read',
        'apps:write:owned',
        'policies:read',
        'policies:request',
        'groups:read',
        'connectors:read',
      ],
    }),
  });
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => owner },
    { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
    { path: '/api/policies/templates', handler: () => ({ items: POLICY_TEMPLATES }) },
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
    { method: 'POST', path: '/api/apps', handler: () => json(201, { id: 'app_n', signingSecret: 's' }) },
    { method: 'PATCH', path: '/api/apps/app_n', handler: () => ({ ok: true, requestsWithdrawn: 1 }) },
    {
      method: 'POST',
      path: '/api/policies/requests',
      handler: () => json(201, { id: `pol_${++n}`, status: 'requested' }),
    },
    {
      method: 'DELETE',
      path: '/api/policies/pol_1',
      handler: () =>
        json(403, {
          error: {
            code: 'FORBIDDEN',
            message: 'You can only withdraw your own requests while they wait for a decision.',
          },
        }),
    },
    {
      method: 'POST',
      path: '/api/apps/app_n/publish',
      handler: () =>
        ++publishes === 1
          ? json(403, { error: { code: 'FORBIDDEN', message: 'A security admin has to review this app first.' } })
          : { ok: true },
    },
  ]);
  const u = userEvent.setup();
  renderWithProviders(
    <Routes>
      <Route path="/new" element={<AppWizardPage />} />
      <Route path="*" element={<p>the app page</p>} />
    </Routes>,
    { route: '/new' },
  );
  const go = async () => u.click(screen.getByRole('button', { name: /Continue|Skip test/ }));
  await u.click(await screen.findByRole('radio', { name: /Web app/ }));
  await u.type(screen.getByLabelText(/Application name/), 'Team Wiki');
  await go();
  await u.type(await screen.findByLabelText(/Internal hostname/), 'wiki.corp.internal');
  const group = () => screen.queryByRole('checkbox', { name: /Engineering/ });
  for (let i = 0; i < 8 && !screen.queryByRole('button', { name: /^Publish/ }); i++) {
    if (group() && !(group() as HTMLInputElement).checked) await u.click(group()!);
    for (const name of [/^Medium/, /HQ/]) {
      const choice = screen.queryByRole('radio', { name });
      if (choice) await u.click(choice);
    }
    await go();
  }
  await u.click(screen.getByRole('button', { name: /^Publish/ }));
  expect(await screen.findByText(/has to review this app first/)).toBeInTheDocument();
  // Back to the address: the server withdraws the request, because the app is another one now.
  while (!screen.queryByLabelText(/Internal hostname/)) await u.click(screen.getByRole('button', { name: /Back/ }));
  await u.type(screen.getByLabelText(/Internal hostname/), 'x');
  for (let i = 0; i < 8 && !screen.queryByRole('button', { name: /^Publish/ }); i++) await go();
  await u.click(screen.getByRole('button', { name: /^Publish/ }));
  expect(await screen.findByText('the app page')).toBeInTheDocument();
  expect(m.find('POST', '/api/policies/requests')).toHaveLength(2);
}, 40000);

it('someone whose company reports no second factor is sent to IT, not round in a circle', async () => {
  mockFetch([
    {
      path: '/api/auth/session',
      handler: () =>
        session({ user: user({ authStrength: 'password', roles: ['user'], permissions: [] }), isAdmin: false }),
    },
    { path: '/api/auth/passkeys', handler: () => ({ items: [], reauthMinutes: 30, withoutPassword: true }) },
    { path: '/api/auth/mfa/status', handler: () => ({ enrolled: false, available: false }) },
    { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
    { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
    { path: '/api/portal/sso', handler: () => ({}) },
    {
      method: 'POST',
      path: '/api/auth/passkeys/register/options',
      handler: () => json(403, { error: { code: 'REAUTH_REQUIRED', message: 'Sign in again' } }),
    },
  ]);
  vi.stubGlobal('PublicKeyCredential', class {});
  renderWithProviders(<SecurityPage />);
  await userEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }));
  expect(await screen.findByText('Ask IT for a setup link')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'Sign in again' })).toBeNull();
}, 20000);
