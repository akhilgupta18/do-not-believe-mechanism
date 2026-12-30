import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AlertsCard, EmailCard } from './EmailCard';
import { InviteResult } from './InviteResult';
import { mockFetch, renderWithProviders, session, user } from '../test/utils';

afterEach(() => vi.unstubAllGlobals());
const admin = {
  path: '/api/auth/session',
  handler: () =>
    session({ user: user({ roles: ['user', 'super_admin'], permissions: ['*', 'settings:read', 'settings:write'] }) }),
};
const auditor = {
  path: '/api/auth/session',
  handler: () => session({ user: user({ roles: ['user', 'auditor'], permissions: ['settings:read'] }) }),
};
const server = {
  configured: true,
  host: 'smtp.corp.test',
  port: 587,
  security: 'starttls',
  username: 'mailer',
  hasPassword: true,
  fromAddress: 'it@corp.test',
  fromName: 'Corp IT',
  lastSuccessAt: null,
  lastError: null,
  lastErrorAt: null,
};
const alerts = {
  emailConfigured: true,
  enabled: true,
  toAdmins: true,
  extraRecipients: [],
  categories: ['emergency', 'lockouts', 'connectors', 'backups', 'requests', 'updates'],
  admins: ['admin@corp.test'],
  backupsMonitored: true,
  lastDeliveryAt: null,
  lastError: null,
};

describe('Email card', () => {
  it('sets up a mail server; the port follows the encryption', async () => {
    let saved: object = { configured: false };
    const m = mockFetch([
      admin,
      { path: '/api/settings/email', handler: () => saved },
      {
        method: 'PUT',
        path: '/api/settings/email',
        handler: () => {
          saved = server;
          return { ok: true };
        },
      },
    ]);
    renderWithProviders(<EmailCard />);
    await userEvent.type(await screen.findByLabelText(/^Server/), 'smtp.corp.test');
    await userEvent.selectOptions(screen.getByLabelText('Encryption'), 'tls');
    expect(screen.getByLabelText(/^Port/)).toHaveValue(465);
    await userEvent.type(screen.getByLabelText('Username'), 'mailer');
    await userEvent.type(screen.getByLabelText('Password'), 's3cret');
    await userEvent.type(screen.getByLabelText(/^Sender address/), 'it@corp.test');
    await userEvent.type(screen.getByLabelText(/^Sender name/), 'Corp IT');
    expect(screen.queryByRole('button', { name: 'Send test email' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Save mail server' }));
    await waitFor(() =>
      expect(m.find('PUT', '/api/settings/email')[0]!.body).toEqual({
        auth: 'password',
        host: 'smtp.corp.test',
        port: 465,
        security: 'tls',
        username: 'mailer',
        password: 's3cret',
        fromAddress: 'it@corp.test',
        fromName: 'Corp IT',
      }),
    );
    expect(await screen.findByText('Not tested')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });

  it('keeps the saved password when it is left empty, and shows why a test failed', async () => {
    const m = mockFetch([
      admin,
      { path: '/api/settings/email', handler: () => server },
      { method: 'PUT', path: '/api/settings/email', handler: () => ({ ok: true }) },
      {
        method: 'POST',
        path: '/api/settings/email/test',
        handler: () => ({ ok: false, message: 'The mail server refused the username or password.' }),
      },
    ]);
    renderWithProviders(<EmailCard />);
    await userEvent.click(await screen.findByRole('button', { name: 'Send test email' }));
    expect(await screen.findByText('The mail server refused the username or password.')).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Sender name/), '!');
    expect(screen.getByRole('button', { name: 'Send test email' })).toBeDisabled(); // it would test the saved values
    await userEvent.click(screen.getByRole('button', { name: 'Save mail server' }));
    await waitFor(() => expect(m.find('PUT', '/api/settings/email')[0]!.body).not.toHaveProperty('password'));
  });

  it('is read-only without the permission', async () => {
    mockFetch([auditor, { path: '/api/settings/email', handler: () => server }]);
    renderWithProviders(<EmailCard />);
    expect(await screen.findByLabelText(/^Server/)).toBeDisabled();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });
});

describe('Alerts card', () => {
  it('asks for a mail server first', async () => {
    mockFetch([admin, { path: '/api/settings/alerts', handler: () => ({ ...alerts, emailConfigured: false }) }]);
    renderWithProviders(<AlertsCard />);
    expect(await screen.findByText('Set up email first')).toBeInTheDocument();
  });

  it('shows who gets alerts and saves other addresses and fewer categories', async () => {
    const m = mockFetch([
      admin,
      {
        path: '/api/settings/alerts',
        handler: () => ({ ...alerts, lastError: 'The mail server did not answer in time.' }),
      },
      { method: 'PUT', path: '/api/settings/alerts', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<AlertsCard />);
    expect(await screen.findByText('admin@corp.test')).toBeInTheDocument();
    expect(screen.getByText(/did not answer in time/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save alerts' })).toBeDisabled();
    await userEvent.click(screen.getByRole('checkbox', { name: /Connectors/ }));
    await userEvent.type(screen.getByLabelText('Other addresses'), 'soc@corp.test, oncall@corp.test');
    await userEvent.click(screen.getByRole('button', { name: 'Save alerts' }));
    await waitFor(() =>
      expect(m.find('PUT', '/api/settings/alerts')[0]!.body).toEqual({
        enabled: true,
        toAdmins: true,
        extraRecipients: ['soc@corp.test', 'oncall@corp.test'],
        categories: ['emergency', 'lockouts', 'backups', 'requests', 'updates'],
      }),
    );
  });
});

it('invitation result: emailed, failed, or no mail server', () => {
  const r = { inviteUrl: 'https://c.test/accept-invite#token=x', expiresInDays: 7, note: 'Note.' };
  const { rerender } = renderWithProviders(<InviteResult email="a@b.c" result={{ ...r, emailed: true }} />);
  expect(screen.getByText('Invitation emailed to a@b.c')).toBeInTheDocument();
  rerender(<InviteResult email="a@b.c" result={{ ...r, emailed: false, emailError: 'Refused.' }} />);
  expect(screen.getByText('The email could not be sent')).toBeInTheDocument();
  expect(screen.getByText('Send this link to a@b.c')).toBeInTheDocument();
  rerender(<InviteResult email="a@b.c" result={{ ...r, emailed: false }} />);
  expect(screen.getByText(/Settings → Email/)).toBeInTheDocument();
});
