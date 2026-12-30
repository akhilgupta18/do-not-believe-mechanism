import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { LoginPage, DEMO_PASSWORD, ssoErrorMessage } from './Login';
import { json, mockFetch, renderWithProviders, session, user } from '../test/utils';
import type { SessionInfo } from '../lib/types';

afterEach(() => vi.unstubAllGlobals());

function setup(initial: SessionInfo) {
  let current = initial;
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => current },
    {
      path: '/api/auth/providers',
      handler: () => ({
        local: true,
        providers: [{ id: 'idp_okta', name: 'Okta', kind: 'oidc', startUrl: '/api/auth/oidc/idp_okta/start' }],
      }),
    },
    {
      method: 'POST',
      path: '/api/auth/login',
      handler: (c) => {
        const b = c.body as { email: string; password: string };
        if (b.password !== DEMO_PASSWORD)
          return json(401, {
            error: { code: 'INVALID_CREDENTIALS', message: 'Email or password is incorrect.', requestId: 'req-bad' },
          });
        current = session({
          csrfToken: 'after-login',
          user: user({
            id: 'usr_alice',
            email: b.email,
            displayName: 'Alice Engineer',
            roles: ['user'],
            permissions: ['portal:use'],
            authStrength: 'password',
          }),
          mfaPending: true,
          isAdmin: false,
        });
        return { mfaRequired: true };
      },
    },
    { path: '/api/dev/mfa-code', handler: () => ({ code: '123456', note: 'Demo-only helper.' }) },
    {
      method: 'POST',
      path: '/api/auth/mfa',
      handler: (c) => {
        if ((c.body as { code: string }).code !== '123456')
          return json(401, {
            error: { code: 'INVALID_CREDENTIALS', message: 'That code is not valid.', requestId: 'r' },
          });
        current = session({
          csrfToken: 'after-mfa',
          user: user({
            id: 'usr_alice',
            email: 'alice@demo.dnb.local',
            displayName: 'Alice Engineer',
            roles: ['user'],
            permissions: ['portal:use'],
          }),
          isAdmin: false,
        });
        return { ok: true };
      },
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/portal" element={<h1>Portal home</h1>} />
      <Route path="/admin" element={<h1>Admin home</h1>} />
    </Routes>,
    { route: '/login?error=unverified_email' },
  );
  return m;
}

describe('Login', () => {
  it('fills a demo account, completes MFA with the demo code and lands on the portal', async () => {
    const m = setup(session({ user: null, isAdmin: false }));
    const u = userEvent.setup();

    expect(await screen.findByText(/did not confirm your email address/)).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: /Continue with Okta/ })).toHaveAttribute(
      'href',
      '/api/auth/oidc/idp_okta/start',
    );

    await u.click(screen.getByRole('button', { name: /Use demo account Alice Engineer/ }));
    expect(screen.getByLabelText('Work email')).toHaveValue('alice@demo.dnb.local');
    expect(screen.getByLabelText('Password')).toHaveValue(DEMO_PASSWORD);

    await u.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('heading', { name: "Verify it's you" })).toBeInTheDocument();
    expect(m.find('POST', '/api/auth/login')[0]!.body).toEqual({
      email: 'alice@demo.dnb.local',
      password: DEMO_PASSWORD,
    });

    await u.click(screen.getByRole('button', { name: /Fetch demo code/ }));
    await waitFor(() => expect(screen.getByLabelText('Authentication code')).toHaveValue('123456'));
    expect(m.find('GET', '/api/dev/mfa-code')[0]!.url).toContain('email=alice%40demo.dnb.local');

    await u.click(screen.getByRole('button', { name: 'Verify' }));
    expect(await screen.findByRole('heading', { name: 'Portal home' })).toBeInTheDocument();
    // CSRF token is refreshed from the session after login (cookie rotates).
    expect(m.find('POST', '/api/auth/mfa')[0]!.headers['x-csrf-token']).toBe('after-login');
  });

  it('shows the API error with its reference on bad credentials', async () => {
    setup(session({ user: null, isAdmin: false }));
    const u = userEvent.setup();
    await u.type(await screen.findByLabelText('Work email'), 'bob@demo.dnb.local');
    await u.type(screen.getByLabelText('Password'), 'wrong');
    await u.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Email or password is incorrect.')).toBeInTheDocument();
    expect(screen.getByText('Reference: req-bad')).toBeInTheDocument();
  });

  it('validates the MFA code format client-side', async () => {
    setup(session({ user: user({ authStrength: 'password' }), mfaPending: true, isAdmin: false }));
    const u = userEvent.setup();
    const input = await screen.findByLabelText('Authentication code');
    await u.type(input, '12ab');
    expect(input).toHaveValue('12');
    await u.click(screen.getByRole('button', { name: 'Verify' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter the 6-digit code from your authenticator app.');
  });

  it('never renders free text from ?error= (content injection): unknown codes show a generic message', () => {
    expect(ssoErrorMessage('Call +1-555-0100 to restore access')).toMatch(/^Single sign-on failed/);
    expect(ssoErrorMessage('admin_link_refused')).toMatch(/Administrator accounts/);
    expect(ssoErrorMessage('idp_unreachable')).toMatch(/not responding.*emergency sign-in/);
    expect(ssoErrorMessage(null)).toBeNull();
  });

  it('says so (with a retry) when the sign-in options cannot be loaded, instead of silently hiding SSO', async () => {
    let fail = true;
    mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false }) },
      {
        path: '/api/auth/providers',
        handler: () =>
          fail
            ? json(429, { error: { code: 'RATE_LIMITED', message: 'Too many requests.' } })
            : {
                local: true,
                providers: [{ id: 'idp_okta', name: 'Okta', kind: 'oidc', startUrl: '/api/auth/oidc/idp_okta/start' }],
              },
      },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/login" element={<LoginPage />} />
      </Routes>,
      { route: '/login' },
    );
    expect(await screen.findByText('Sign-in options could not be loaded')).toBeInTheDocument();
    fail = false;
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('link', { name: /Continue with Okta/ })).toBeInTheDocument();
    expect(screen.queryByText('Sign-in options could not be loaded')).not.toBeInTheDocument();
  });
});
