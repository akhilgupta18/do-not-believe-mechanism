import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session } from '../test/utils';
import { SsoLinkCard } from './SsoLinkCard';

const base = { path: '/api/auth/session', handler: () => session() };
const okta = { id: 'idp_okta', name: 'Okta' };
const status = (linked: unknown, providers: unknown[] = [okta]) => ({
  path: '/api/auth/sso-link',
  handler: () => ({ linked, providers }),
});
afterEach(() => vi.unstubAllGlobals());

describe('SsoLinkCard', () => {
  it('starts linking and sends the browser to the provider', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, assign });
    const m = mockFetch([
      base,
      status(null),
      { method: 'POST', path: '/api/auth/sso-link', handler: () => ({ url: 'https://okta.example/authorize' }) },
    ]);
    renderWithProviders(<SsoLinkCard onReauth={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Link to Okta' }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith('https://okta.example/authorize'));
    expect(m.find('POST', '/api/auth/sso-link')[0]!.body).toEqual({ providerId: 'idp_okta' });
  });

  it('asks for a fresh sign-in when the session is too old', async () => {
    const onReauth = vi.fn();
    mockFetch([
      base,
      status(null),
      {
        method: 'POST',
        path: '/api/auth/sso-link',
        handler: () => json(403, { error: { code: 'REAUTH_REQUIRED', message: 'Sign in again' } }),
      },
    ]);
    renderWithProviders(<SsoLinkCard onReauth={onReauth} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Link to Okta' }));
    await waitFor(() => expect(onReauth).toHaveBeenCalled());
  });

  it('shows the result: linked, or why not (known codes only)', async () => {
    mockFetch([base, status({ ...okta, enabled: true }, [okta, { id: 'idp_b', name: 'Entra' }])]);
    const { unmount } = renderWithProviders(<SsoLinkCard onReauth={() => {}} />, {
      route: '/portal/security?sso=linked',
    });
    expect(await screen.findByText('Your account is linked')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Link to Entra instead' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Okta/ })).toBeNull();
    unmount();
    const r = renderWithProviders(<SsoLinkCard onReauth={() => {}} />, {
      route: '/portal/security?sso_error=link_email_mismatch',
    });
    expect(await screen.findByText(/different email address/)).toBeInTheDocument();
    r.unmount();
    renderWithProviders(<SsoLinkCard onReauth={() => {}} />, { route: '/portal/security?sso_error=Call%20555' });
    expect(await screen.findByText(/^Linking failed/)).toBeInTheDocument();
  });

  it('stays away when the organization has no single sign-on', async () => {
    const m = mockFetch([base, status(null, [])]);
    renderWithProviders(<SsoLinkCard onReauth={() => {}} />);
    await waitFor(() => expect(m.find('GET', '/api/auth/sso-link').length).toBe(1));
    await waitFor(() => expect(screen.queryByText('Single sign-on')).toBeNull());
  });
});
