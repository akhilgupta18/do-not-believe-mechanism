/** Where people land after they finish something: deleting, creating, accepting an invitation. */
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactElement } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { AcceptInvitePage } from './pages/AcceptInvite';
import DeviceDetailPage from './pages/admin/DeviceDetail';
import GroupDetailPage from './pages/admin/GroupDetail';
import IdpDetailPage from './pages/admin/IdpDetail';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import UserDetailPage from './pages/admin/UserDetail';
import { mockFetch, renderWithProviders, session, user, type Route as Mock } from './test/utils';

afterEach(() => vi.unstubAllGlobals());

const at = '2026-01-01T00:00:00Z';
const Here = () => {
  const l = useLocation();
  return <p data-testid="here">{l.pathname + l.search}</p>;
};
const open = (path: string, page: ReactElement, route: string, mocks: Mock[], s = session()) => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => s },
    ...mocks,
    {
      path: /^\/api\/(groups|users|apps|agents|devices|identity-checks|policies\/templates)$/,
      handler: () => ({ items: [], total: 0 }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path={path} element={page} />
      <Route path="*" element={<Here />} />
    </Routes>,
    { route },
  );
  return m;
};
const landsOn = (where: string) => waitFor(() => expect(screen.getByTestId('here')).toHaveTextContent(where));

const policy = {
  id: 'x',
  name: 'Rule',
  description: '',
  enabled: true,
  mode: 'monitor',
  effect: 'allow',
  priority: 100,
  subjects: { everyone: true },
  targets: { all: true },
  conditions: {},
  obligations: {},
  status: 'active',
  version: 1,
  created_at: at,
  updated_at: at,
};
it.each([
  [
    'group',
    'groups',
    <GroupDetailPage />,
    { id: 'x', name: 'Eng', description: '', members: [] },
    'Delete group',
    'Eng',
  ],
  [
    'identity provider',
    'identity-providers',
    <IdpDetailPage />,
    {
      id: 'x',
      name: 'Okta',
      kind: 'oidc',
      issuer_url: 'https://idp.example.com',
      client_id: 'c',
      scopes: 'openid',
      redirectUri: 'https://dnb/cb',
      enabled: true,
      config: {},
      claim_mappings: {},
      group_mappings: [],
      created_at: at,
    },
    'Delete',
    'Okta',
  ],
  [
    'device',
    'devices',
    <DeviceDetailPage />,
    {
      id: 'x',
      name: 'MacBook',
      ownership: 'corporate',
      managed: true,
      os_type: 'macos',
      os_version: '26',
      posture_status: 'healthy',
      failed_checks: [],
      last_checkin_at: at,
      created_at: at,
      history: [],
    },
    'Revoke device',
    null,
  ],
  [
    'person',
    'users',
    <UserDetailPage />,
    {
      id: 'x',
      email: 'bob@corp',
      display_name: 'Bob',
      status: 'active',
      mfa_enrolled: true,
      last_login_at: null,
      created_at: at,
      idp_id: null,
      failed_logins: 0,
      locked_until: null,
      groups: [],
      roles: ['user'],
      devices: [],
      sessions: [],
      risk: [],
    },
    'Delete',
    'bob@corp',
  ],
  ['policy', 'policies', <PolicyBuilderPage />, policy, 'Delete', 'Rule'],
])('after removing a %s: back to the list', async (_what, list, page, record, button, typed) => {
  const m = open(`/admin/${list}/:id`, page, `/admin/${list}/x`, [
    { path: `/api/${list}/x`, handler: () => record },
    { method: 'DELETE', path: `/api/${list}/x`, handler: () => ({ ok: true }) },
    {
      method: 'POST',
      path: '/api/policies/impact',
      handler: () => ({ evaluated: 0, gained: 0, lost: 0, changed: 0, changes: [], assumptions: '' }),
    },
  ]);
  await userEvent.click(await screen.findByRole('button', { name: button }));
  const dialog = await screen.findByRole('dialog');
  if (typed) await userEvent.type(within(dialog).getByRole('textbox'), typed);
  await userEvent.click(within(dialog).getByRole('button', { name: /^(Delete|Revoke)/ }));
  await landsOn(`/admin/${list}`);
  expect(m.find('DELETE', `/api/${list}/x`)).toHaveLength(1);
});

it.each([
  ['a security admin creates a policy and stays on it', ['*'], '/api/policies', '/admin/policies/new1'],
  [
    'an app owner asks for one and sees the requests',
    ['policies:request', 'policies:read', 'groups:read', 'apps:read', 'apps:read:owned', 'users:read'],
    '/api/policies/requests',
    '/admin/policies?tab=requested',
  ],
])('%s', async (_what, permissions, posted, where) => {
  const m = open(
    '/admin/policies/new',
    <PolicyBuilderPage />,
    '/admin/policies/new',
    [
      {
        path: '/api/groups',
        handler: () => ({
          items: [{ id: 'g', name: 'Engineering', description: '', source: 'local', created_at: at, member_count: 2 }],
        }),
      },
      {
        path: '/api/apps',
        handler: () => ({ items: [{ id: 'a', name: 'GitLab', status: 'published', sensitivity: 'high' }] }),
      },
      { method: 'POST', path: posted, handler: () => ({ id: 'new1' }) },
    ],
    session({ user: user({ permissions }) }),
  );
  await userEvent.click(await screen.findByRole('checkbox', { name: /Engineering/ }));
  await userEvent.click(await screen.findByRole('checkbox', { name: /GitLab/ }));
  await userEvent.type(screen.getByLabelText(/^Name/), 'Engineers');
  await userEvent.selectOptions(screen.getByLabelText(/Mode/), 'monitor');
  await userEvent.click(screen.getAllByRole('button', { name: /^(Create policy|Save|Submit)/ })[0]!);
  await landsOn(where);
  expect(m.find('POST', posted)).toHaveLength(1);
});

it('after accepting an invitation: on to securing the account', async () => {
  open('/accept-invite', <AcceptInvitePage />, '/accept-invite?token=inv_abcdefghijklmnopqrstu', [
    { method: 'POST', path: '/api/auth/accept-invite', handler: () => ({ ok: true }) },
  ]);
  await userEvent.type(await screen.findByLabelText(/^Password/), 'four words make sense');
  await userEvent.type(screen.getByLabelText(/^Confirm/), 'four words make sense');
  await userEvent.click(screen.getByRole('button', { name: /Create|Activate|account/i }));
  await landsOn('/portal/security?welcome=1');
});
