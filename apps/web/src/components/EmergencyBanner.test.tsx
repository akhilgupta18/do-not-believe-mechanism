import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { EmergencyBanner } from './EmergencyBanner';
import { EmergencyLoginPage } from '../pages/EmergencyLogin';
import { json, mockFetch, renderWithProviders, session, user } from '../test/utils';
import type { EmergencyStatus } from '../lib/types';

afterEach(() => vi.unstubAllGlobals());

const inAnHour = new Date(Date.now() + 3_600_000).toISOString();
const active = {
  id: 'ses_1',
  accountId: 'usr_bg1',
  account: 'bg-abcdefgh',
  label: 'Office safe',
  startedAt: new Date().toISOString(),
  expiresAt: inAnHour,
  ip: '203.0.113.7',
};
const status = (over: Partial<EmergencyStatus>): EmergencyStatus => ({
  activeSessions: [],
  resealRequired: [],
  currentSessionIsEmergency: false,
  ...over,
});

describe('Emergency access banner (every admin page)', () => {
  it('someone is signed in with an emergency account: danger, with who/where, and a super admin can end it', async () => {
    let ended = false;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/emergency-access/status', handler: () => status({ activeSessions: ended ? [] : [active] }) },
      {
        method: 'POST',
        path: '/api/emergency-access/sessions/ses_1/end',
        handler: () => {
          ended = true;
          return { ok: true };
        },
      },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('Emergency access is in use')).toBeInTheDocument();
    expect(screen.getByText(/Office safe \(bg-abcdefgh\)/)).toBeInTheDocument();
    expect(screen.getByText(/from 203\.0\.113\.7/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'End it now' }));
    await waitFor(() => expect(m.find('POST', '/api/emergency-access/sessions/ses_1/end')).toHaveLength(1));
    await waitFor(() => expect(screen.queryByText('Emergency access is in use')).not.toBeInTheDocument());
  });

  it('somebody who may not see the settings learns that it is in use, but no name or address', async () => {
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () => session({ user: user({ roles: ['user', 'app_owner'], permissions: ['apps:read'] }) }),
      },
      {
        path: '/api/emergency-access/status',
        handler: () =>
          status({
            activeSessions: [{ id: active.id, startedAt: active.startedAt, expiresAt: active.expiresAt } as never],
          }),
      },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('Emergency access is in use')).toBeInTheDocument();
    expect(screen.getByText('An emergency account')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/undefined|null|bg-/);
  });

  it('non-super admins see it too, without the button', async () => {
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          session({ user: user({ roles: ['user', 'auditor'], permissions: ['apps:read', 'users:read'] }) }),
      },
      { path: '/api/emergency-access/status', handler: () => status({ activeSessions: [active] }) },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('Emergency access is in use')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'End it now' })).not.toBeInTheDocument();
  });

  it('inside the emergency session itself: says so, and when it ends', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: user({ id: 'usr_bg1', breakGlass: true }) }) },
      {
        path: '/api/emergency-access/status',
        handler: () => status({ activeSessions: [active], currentSessionIsEmergency: true }),
      },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('You are signed in with an emergency account')).toBeInTheDocument();
    expect(screen.getByText(/This session ends at/)).toBeInTheDocument();
  });

  it('an account was used and needs new credentials: a warning linking to Settings', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/emergency-access/status',
        handler: () =>
          status({
            resealRequired: [
              { id: 'usr_bg1', account: 'bg-abcdefgh', label: 'Office safe', lastUsedAt: new Date().toISOString() },
            ],
          }),
      },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('An emergency account was used and needs new credentials')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Reseal it in Settings/ })).toHaveAttribute(
      'href',
      '/admin/settings#emergency-access',
    );
  });

  it('nothing to report: no banner', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/emergency-access/status', handler: () => status({}) },
    ]);
    const { container } = renderWithProviders(<EmergencyBanner />);
    await waitFor(() => expect(m.find('GET', '/api/emergency-access/status')).toHaveLength(1));
    expect(container.textContent).toBe('');
  });
});

describe('Emergency sign-in page', () => {
  it('posts the sealed credentials and shows the server error on failure', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: null, isAdmin: false }) },
      {
        method: 'POST',
        path: '/api/auth/emergency',
        handler: () =>
          json(401, { error: { code: 'INVALID_CREDENTIALS', message: 'Those emergency credentials are not valid.' } }),
      },
    ]);
    renderWithProviders(<EmergencyLoginPage />, { route: '/login/emergency?org=demo' });
    expect(await screen.findByText('This raises an alert')).toBeInTheDocument();
    const submit = screen.getByRole('button', { name: 'Sign in with emergency access' });
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/Emergency account/), 'BG-ABCDEFGH');
    await userEvent.type(screen.getByLabelText(/Emergency password/), 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE');
    await userEvent.type(screen.getByLabelText(/Authentication code/), '123456');
    await userEvent.click(submit);
    expect(await screen.findByText('Those emergency credentials are not valid.')).toBeInTheDocument();
    expect(m.find('POST', '/api/auth/emergency')[0]!.body).toEqual({
      organization: 'demo',
      account: 'bg-abcdefgh',
      password: 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE',
      code: '123456',
    });
  });
});
