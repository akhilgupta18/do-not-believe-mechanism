/** PoCs for NEW findings of the fifth web pass (WEB5-n). Each test passes while the bug exists. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { LoginPage } from './pages/Login';
import { EditIdpModal } from './components/EditIdpModal';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';
import type { IdpRow } from './lib/types';

afterEach(() => vi.unstubAllGlobals());

describe('review5 PoCs', () => {
  it('WEB5-1: email discovery runs only on blur; an autofilled/Enter submit in an SSO-only tenant never shows the SSO button', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false, demoMode: false, tenant: null }) },
      { path: '/api/auth/providers', handler: (c) => (c.url.includes('email=')
        ? { local: false, organization: { name: 'Acme', slug: 'acme' }, providers: [{ id: 'idp_okta', name: 'Okta', kind: 'oidc', startUrl: '/api/auth/oidc/idp_okta/start' }] }
        : { local: false, providers: [], organizationRequired: true }) },
      { method: 'POST', path: '/api/auth/login', handler: () => json(401, { error: { code: 'INVALID_CREDENTIALS', message: 'Password sign-in is disabled. Use your organization\'s single sign-on.' } }) },
    ]);
    renderWithProviders(<Routes><Route path="/login" element={<LoginPage />} /></Routes>, { route: '/login' });
    // Password-manager autofill: values change, no focus/blur.
    fireEvent.change(await screen.findByLabelText(/work email/i), { target: { value: 'jane@acme.com' } });
    fireEvent.change(screen.getByLabelText(/^Password/), { target: { value: 'whatever-it-was' } });
    fireEvent.submit(screen.getByRole('button', { name: /^Sign in$/ }).closest('form')!);
    expect(await screen.findByText(/Password sign-in is disabled\. Use your organization's single sign-on/)).toBeInTheDocument();
    expect(m.calls.some((c) => c.path === '/api/auth/providers' && c.url.includes('email='))).toBe(false);
    expect(screen.queryByRole('link', { name: /continue with okta/i })).toBeNull();
  });

  it('WEB5-2: rotating only the OIDC client secret warns the provider will be disabled (the API keeps it enabled); non-super admins can edit issuer/client ID the API refuses', async () => {
    const idp: IdpRow = { id: 'idp_okta', name: 'Okta', kind: 'oidc', enabled: true, issuer_url: 'https://acme.okta.com', client_id: 'cid', has_client_secret: true, scopes: 'openid email profile groups',
      claim_mappings: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' }, group_mappings: [], last_test_at: null, last_test_result: { ok: true }, created_at: '', updated_at: '' };
    const secAdmin = user({ roles: ['user', 'security_admin'], permissions: ['idp:read', 'idp:write', 'groups:read'] });
    mockFetch([{ path: '/api/auth/session', handler: () => session({ user: secAdmin }) }]);
    renderWithProviders(<EditIdpModal idp={idp} groups={[]} open onClose={() => {}} onSaved={() => {}} />);
    await userEvent.type(await screen.findByLabelText(/Client secret/), 'new-secret');
    expect(screen.getByText(/The provider will be disabled when you save/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText(/Issuer URL/)).toBeEnabled()); // security admin, yet API: super-admin only
  });
});
