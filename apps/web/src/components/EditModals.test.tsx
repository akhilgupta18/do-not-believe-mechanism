import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { EditAppModal } from './EditAppModal';
import { EditIdpModal } from './EditIdpModal';
import { json, mockFetch, renderWithProviders, session } from '../test/utils';
import type { AppDetail, IdpRow } from '../lib/types';

afterEach(() => vi.unstubAllGlobals());

const app: AppDetail = {
  id: 'app_wiki',
  name: 'Team Wiki',
  description: 'Runbooks',
  app_type: 'web',
  environment: 'production',
  protocol: 'http',
  internal_host: 'wiki.corp.internal',
  internal_port: 8080,
  public_alias: 'wiki',
  sensitivity: 'medium',
  connector_group_id: 'cg_hq',
  status: 'published',
  health_status: 'healthy',
  last_health_check_at: null,
  icon: '',
  owner_user_id: 'usr_admin',
  secret_version: 1,
  created_at: '',
  updated_at: '',
  owner_name: 'Ada Admin',
  owner_email: 'admin@demo.dnb.local',
  connector_group_name: 'HQ',
  connectors: [],
  connectorHealthy: true,
  policies: [],
  pendingPolicyRequests: [],
  canEdit: true,
  launchUrl: 'http://wiki.apps.localhost:8080/',
};

const baseRoutes = [
  { path: '/api/auth/session', handler: () => session({ appUrlTemplate: 'https://{alias}.apps.example.com/' }) },
  {
    path: '/api/users',
    handler: () => ({
      items: [
        { id: 'usr_admin', email: 'admin@demo.dnb.local', display_name: 'Ada Admin' },
        { id: 'usr_carol', email: 'carol@demo.dnb.local', display_name: 'Carol Owner' },
      ],
      total: 2,
    }),
  },
  {
    path: '/api/connector-groups',
    handler: () => ({
      items: [
        { id: 'cg_hq', name: 'HQ', health: 'healthy', connectors: [] },
        { id: 'cg_aws', name: 'AWS', health: 'no_connectors', connectors: [] },
      ],
    }),
  },
];

describe('Edit application', () => {
  it('validates, previews the new address and sends only changed fields', async () => {
    const m = mockFetch([
      ...baseRoutes,
      { method: 'PATCH', path: '/api/apps/app_wiki', handler: () => ({ ok: true }) },
    ]);
    const onSaved = vi.fn();
    const u = userEvent.setup();
    renderWithProviders(<EditAppModal app={app} open onClose={() => {}} onSaved={onSaved} />);

    const save = await screen.findByRole('button', { name: 'Save changes' });
    expect(save).toBeDisabled(); // nothing changed yet

    const host = screen.getByLabelText(/Internal host/);
    await u.clear(host);
    await u.type(host, 'https://bad/path');
    await u.click(save);
    expect(await screen.findByText(/hostname or IP only/)).toBeInTheDocument();
    expect(m.find('PATCH', '/api/apps/app_wiki')).toHaveLength(0);

    await u.clear(host);
    await u.type(host, 'kb.corp.internal');
    const alias = screen.getByLabelText(/Public alias/);
    await u.clear(alias);
    await u.type(alias, 'kb');
    expect(screen.getByText('Users reach it at https://kb.apps.example.com/')).toBeInTheDocument();
    expect(screen.getByText("The app's address will change")).toBeInTheDocument();
    await u.click(save);

    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(m.find('PATCH', '/api/apps/app_wiki')[0]!.body).toEqual({
      internalHost: 'kb.corp.internal',
      publicAlias: 'kb',
    });
  });

  it('shows server-side field errors on the right field', async () => {
    mockFetch([
      ...baseRoutes,
      {
        method: 'PATCH',
        path: '/api/apps/app_wiki',
        handler: () =>
          json(409, {
            error: {
              code: 'CONFLICT',
              message: 'Alias in use',
              details: { fields: [{ path: 'publicAlias', message: 'Already in use' }] },
            },
          }),
      },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<EditAppModal app={app} open onClose={() => {}} onSaved={() => {}} />);
    const alias = await screen.findByLabelText(/Public alias/);
    await u.clear(alias);
    await u.type(alias, 'gitlab');
    await u.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText('Already in use')).toBeInTheDocument();
  });
});

const idp: IdpRow = {
  id: 'idp_1',
  name: 'Corp SSO',
  kind: 'oidc',
  enabled: true,
  issuer_url: 'https://login.example.com',
  client_id: 'abc',
  has_client_secret: true,
  scopes: 'openid email profile groups',
  claim_mappings: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' },
  group_mappings: [{ claim: 'eng', groupId: 'grp_eng' }],
  last_test_at: null,
  last_test_result: { ok: true },
  created_at: '',
  updated_at: '',
};
const groups = [
  { id: 'grp_eng', name: 'Engineering', description: '', source: 'local' as const, created_at: '', member_count: 1 },
  { id: 'grp_fin', name: 'Finance', description: '', source: 'local' as const, created_at: '', member_count: 1 },
];

describe('Edit identity provider', () => {
  it('mapping-only edits keep the provider enabled', async () => {
    const m = mockFetch([
      ...baseRoutes,
      { method: 'PATCH', path: '/api/identity-providers/idp_1', handler: () => ({ ok: true, retestRequired: false }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<EditIdpModal idp={idp} groups={groups} open onClose={() => {}} onSaved={() => {}} />);
    await u.click(await screen.findByRole('button', { name: 'Add mapping' }));
    const claims = screen.getAllByPlaceholderText('e.g. eng-team');
    await u.type(claims[1]!, 'finance');
    await u.selectOptions(screen.getAllByRole('combobox').at(-1)!, 'grp_fin');
    expect(screen.queryByText('This needs a new test login')).not.toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(m.find('PATCH', '/api/identity-providers/idp_1')).toHaveLength(1));
    expect(m.find('PATCH', '/api/identity-providers/idp_1')[0]!.body).toEqual({
      groupMappings: [
        { claim: 'eng', groupId: 'grp_eng' },
        { claim: 'finance', groupId: 'grp_fin' },
      ],
    });
  });

  it('saying that everyone uses a second factor warns that DNB cannot check it, and sends only that', async () => {
    const m = mockFetch([
      ...baseRoutes,
      { method: 'PATCH', path: '/api/identity-providers/idp_1', handler: () => ({ ok: true }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<EditIdpModal idp={idp} groups={groups} open onClose={() => {}} onSaved={() => {}} />);
    expect(screen.queryByText("DNB can't check this")).not.toBeInTheDocument();
    await u.click(await screen.findByLabelText(/Everyone who signs in here has used a second factor/));
    expect(screen.getByText("DNB can't check this")).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(m.find('PATCH', '/api/identity-providers/idp_1')).toHaveLength(1));
    expect(m.find('PATCH', '/api/identity-providers/idp_1')[0]!.body).toEqual({ trustMfa: true });
  });

  it('rotating only the client secret keeps the provider enabled, so it does not warn about a new test login', async () => {
    const m = mockFetch([
      ...baseRoutes,
      { method: 'PATCH', path: '/api/identity-providers/idp_1', handler: () => ({ ok: true, retestRequired: false }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<EditIdpModal idp={idp} groups={groups} open onClose={() => {}} onSaved={() => {}} />);
    await u.type(await screen.findByLabelText(/Client secret/), 'new-secret');
    expect(screen.queryByText('This needs a new test login')).not.toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(m.find('PATCH', '/api/identity-providers/idp_1')).toHaveLength(1));
    expect(m.find('PATCH', '/api/identity-providers/idp_1')[0]!.body).toEqual({ clientSecret: 'new-secret' });
  });
});
