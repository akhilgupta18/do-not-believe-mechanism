import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ChatAlertsCard } from './ChatAlertsCard';
import { mockFetch, renderWithProviders, session, user } from '../test/utils';

afterEach(() => vi.unstubAllGlobals());
const API = '/api/settings/alert-channels';
const admin = {
  path: '/api/auth/session',
  handler: () =>
    session({ user: user({ roles: ['user', 'super_admin'], permissions: ['*', 'settings:read', 'settings:write'] }) }),
};
const channel = {
  id: 'alc_1',
  kind: 'slack',
  name: '#security',
  host: 'hooks.slack.com',
  enabled: true,
  categories: ['emergency', 'lockouts'],
  lastDeliveryAt: null,
  lastError: null,
};

describe('Slack and Teams alerts', () => {
  it('adds a Teams channel with fewer kinds of alert', async () => {
    const m = mockFetch([
      admin,
      { path: API, handler: () => ({ items: [] }) },
      { method: 'POST', path: API, handler: () => ({ id: 'alc_2' }) },
    ]);
    renderWithProviders(<ChatAlertsCard />);
    await userEvent.click(await screen.findByRole('button', { name: 'Add channel' }));
    const submit = screen.getAllByRole('button', { name: 'Add channel' }).at(-1)!;
    expect(submit).toBeDisabled();
    await userEvent.selectOptions(screen.getByLabelText('Where'), 'teams');
    expect(screen.getByText(/choose Workflows/)).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Name/), 'IT team');
    await userEvent.type(screen.getByLabelText(/^Webhook URL/), 'https://x.environment.api.powerplatform.com/secret');
    await userEvent.click(screen.getByRole('checkbox', { name: 'Locked accounts' }));
    await userEvent.click(submit);
    await waitFor(() =>
      expect(m.find('POST', API)[0]!.body).toEqual({
        kind: 'teams',
        name: 'IT team',
        url: 'https://x.environment.api.powerplatform.com/secret',
        categories: ['emergency', 'recovery', 'connectors', 'backups', 'requests', 'updates', 'monitoring'],
      }),
    );
  });

  it('tests, pauses and edits a channel; an empty URL keeps the saved one', async () => {
    const m = mockFetch([
      admin,
      { path: API, handler: () => ({ items: [{ ...channel, lastError: 'HTTP 500' }] }) },
      {
        method: 'POST',
        path: `${API}/alc_1/test`,
        handler: () => ({ ok: false, message: 'Slack no longer accepts this webhook.' }),
      },
      { method: 'PATCH', path: `${API}/alc_1`, handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<ChatAlertsCard />);
    expect(await screen.findByText(/HTTP 500/)).toBeInTheDocument();
    expect(screen.getByText(/Emergency access, Locked accounts/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Send test' }));
    expect(await screen.findByText('Slack no longer accepts this webhook.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('switch', { name: /Send alerts to #security/ }));
    await waitFor(() => expect(m.find('PATCH', `${API}/alc_1`)[0]!.body).toEqual({ enabled: false }));
    await userEvent.click(screen.getByRole('button', { name: 'Edit #security' }));
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(m.find('PATCH', `${API}/alc_1`)[1]!.body).toEqual({})); // nothing was changed, so nothing is said to have been
  });

  it('is read-only without the permission', async () => {
    mockFetch([
      {
        path: '/api/auth/session',
        handler: () => session({ user: user({ roles: ['user', 'auditor'], permissions: ['settings:read'] }) }),
      },
      { path: API, handler: () => ({ items: [{ ...channel, enabled: false }] }) },
    ]);
    renderWithProviders(<ChatAlertsCard />);
    expect(await screen.findByText('Paused')).toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});
