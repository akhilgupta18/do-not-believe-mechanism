import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { EmergencyBanner } from './EmergencyBanner';
import { EmergencyModeCard } from './EmergencyModeCard';
import { mockFetch, renderWithProviders, session, user } from '../test/utils';
import type { AppEmergency, EmergencyStatus } from '../lib/types';

afterEach(() => vi.unstubAllGlobals());

const inAnHour = new Date(Date.now() + 3_600_000).toISOString();
const off: AppEmergency = {
  eligible: true,
  active: false,
  until: null,
  reason: null,
  startedAt: null,
  startedBy: null,
};
const on: AppEmergency = {
  eligible: true,
  active: true,
  until: inAnHour,
  reason: 'EDR vendor outage',
  startedAt: new Date().toISOString(),
  startedBy: 'admin@example.test',
};
const status = (over: Partial<EmergencyStatus>): EmergencyStatus => ({
  activeSessions: [],
  resealRequired: [],
  currentSessionIsEmergency: false,
  ...over,
});

describe('Emergency mode banner', () => {
  it('lists apps in emergency mode with who turned it on, why, and until when', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/emergency-access/status',
        handler: () =>
          status({
            emergencyApps: [
              {
                id: 'app_gitlab',
                name: 'GitLab',
                until: inAnHour,
                reason: 'EDR vendor outage',
                startedBy: 'admin@example.test',
              },
            ],
          }),
      },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('An app is in emergency mode')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'GitLab' })).toHaveAttribute('href', '/admin/apps/app_gitlab');
    expect(screen.getByText(/turned on by admin@example\.test: "EDR vendor outage"/)).toBeInTheDocument();
  });

  it('shows both notices when an emergency account is in use as well', async () => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/emergency-access/status',
        handler: () =>
          status({
            activeSessions: [
              {
                id: 'ses_1',
                accountId: 'usr_bg1',
                account: 'bg-abcdefgh',
                label: null,
                startedAt: new Date().toISOString(),
                expiresAt: inAnHour,
                ip: null,
              },
            ],
            emergencyApps: [
              { id: 'a1', name: 'GitLab', until: inAnHour, reason: null, startedBy: null },
              { id: 'a2', name: 'Payroll', until: inAnHour, reason: null, startedBy: null },
            ],
          }),
      },
    ]);
    renderWithProviders(<EmergencyBanner />);
    expect(await screen.findByText('Emergency access is in use')).toBeInTheDocument();
    expect(screen.getByText('2 apps are in emergency mode')).toBeInTheDocument();
  });
});

describe('Emergency mode card (app detail)', () => {
  it('a security admin turns it on with a reason and a duration', async () => {
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          session({ user: user({ roles: ['user', 'security_admin'], permissions: ['apps:read', 'policies:write'] }) }),
      },
      { path: '/api/apps/app_gitlab/emergency', handler: () => off },
      { method: 'POST', path: '/api/apps/app_gitlab/emergency', handler: () => on },
    ]);
    renderWithProviders(<EmergencyModeCard appId="app_gitlab" appName="GitLab" />);
    await userEvent.click(await screen.findByRole('button', { name: 'Turn on emergency mode' }));
    // Only super admins choose eligible apps.
    expect(screen.getByRole('switch', { name: /Eligible for emergency mode/ })).toBeDisabled();
    const submit = screen.getByRole('button', { name: 'Turn on' });
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/What is down/), 'EDR vendor outage');
    await userEvent.selectOptions(screen.getByLabelText('For how long'), '60');
    await userEvent.click(submit);
    await waitFor(() => expect(m.find('POST', '/api/apps/app_gitlab/emergency')).toHaveLength(1));
    expect(m.find('POST', '/api/apps/app_gitlab/emergency')[0]!.body).toEqual({
      reason: 'EDR vendor outage',
      minutes: 60,
    });
    expect(await screen.findByText('Emergency mode is on')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'End now' })).toBeInTheDocument();
  });

  it('a super admin marks the app eligible ahead of time', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/apps/app_gitlab/emergency', handler: () => ({ ...off, eligible: false }) },
      { method: 'PUT', path: '/api/apps/app_gitlab/emergency/eligible', handler: () => off },
    ]);
    renderWithProviders(<EmergencyModeCard appId="app_gitlab" appName="GitLab" />);
    await userEvent.click(await screen.findByRole('switch', { name: /Eligible for emergency mode/ }));
    await waitFor(() =>
      expect(m.find('PUT', '/api/apps/app_gitlab/emergency/eligible').map((c) => c.body)).toEqual([
        expect.objectContaining({ eligible: true }),
      ]),
    );
    expect(await screen.findByRole('button', { name: 'Turn on emergency mode' })).toBeInTheDocument();
  });
});
