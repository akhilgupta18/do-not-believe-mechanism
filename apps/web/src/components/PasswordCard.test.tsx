import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { PasswordCard } from './PasswordCard';
import { AllowedDomainsCard } from './AllowedDomainsCard';
import { ResetPasswordPage } from '../pages/ResetPassword';
import { json, mockFetch, renderWithProviders, session } from '../test/utils';

afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});
const me = { path: '/api/auth/session', handler: () => session() };
const fieldError = (path: string, message: string) =>
  json(400, { error: { code: 'VALIDATION_FAILED', message, details: { fields: [{ path, message }] } } });

describe('Change password', () => {
  it('checks the form first, then signs out the other browsers', async () => {
    const m = mockFetch([
      me,
      { method: 'POST', path: '/api/auth/password', handler: () => ({ ok: true, otherSessionsEnded: 2 }) },
    ]);
    renderWithProviders(<PasswordCard onReauth={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Change password' }));
    expect(screen.getByText('Enter your current password.')).toBeInTheDocument();
    expect(screen.getByText('Use at least 12 characters.')).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText(/^Current password/), 'old-password-1');
    await userEvent.type(screen.getByLabelText(/^New password/), 'a-new-long-passphrase');
    await userEvent.type(screen.getByLabelText(/^Confirm the new password/), 'something else');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    expect(screen.getByText('Passwords do not match.')).toBeInTheDocument();
    expect(m.find('POST', '/api/auth/password')).toHaveLength(0);
    await userEvent.clear(screen.getByLabelText(/^Confirm the new password/));
    await userEvent.type(screen.getByLabelText(/^Confirm the new password/), 'a-new-long-passphrase');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/auth/password')[0]!.body).toEqual({
        currentPassword: 'old-password-1',
        newPassword: 'a-new-long-passphrase',
      }),
    );
    expect(await screen.findByText(/signed out on 2 other browsers/)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Current password/)).toHaveValue('');
  });

  it("shows the server's answer next to the field, and asks for a fresh sign-in when needed", async () => {
    let answer = fieldError('currentPassword', 'Wrong password');
    mockFetch([me, { method: 'POST', path: '/api/auth/password', handler: () => answer }]);
    const onReauth = vi.fn();
    renderWithProviders(<PasswordCard onReauth={onReauth} />);
    await userEvent.type(await screen.findByLabelText(/^Current password/), 'not-it-at-all');
    await userEvent.type(screen.getByLabelText(/^New password/), 'a-new-long-passphrase');
    await userEvent.type(screen.getByLabelText(/^Confirm the new password/), 'a-new-long-passphrase');
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    expect(await screen.findByText('Wrong password')).toBeInTheDocument();
    answer = json(403, { error: { code: 'REAUTH_REQUIRED', message: 'Sign in again.' } });
    await userEvent.click(screen.getByRole('button', { name: 'Change password' }));
    await waitFor(() => expect(onReauth).toHaveBeenCalled());
  });
});

describe('Reset password page (help-desk link)', () => {
  it('without a token it explains the link is incomplete', async () => {
    mockFetch([me]);
    renderWithProviders(<ResetPasswordPage />, { route: '/reset-password' });
    expect(await screen.findByText('Link incomplete')).toBeInTheDocument();
  });

  it('takes the token from the fragment, sets the password and points to sign-in', async () => {
    window.location.hash = '#token=dnbpw_abcdefghijklmnopqrstuvwxyz';
    const m = mockFetch([me, { method: 'POST', path: '/api/auth/password-reset', handler: () => ({ ok: true }) }]);
    renderWithProviders(<ResetPasswordPage />, { route: '/reset-password' });
    expect(window.location.hash).toBe(''); // removed from the address bar at once
    await userEvent.type(await screen.findByLabelText(/^New password/), 'short');
    await userEvent.click(screen.getByRole('button', { name: 'Save the new password' }));
    expect(screen.getByText('Use at least 12 characters.')).toBeInTheDocument();
    await userEvent.clear(screen.getByLabelText(/^New password/));
    await userEvent.type(screen.getByLabelText(/^New password/), 'a-new-long-passphrase');
    await userEvent.type(screen.getByLabelText(/^Confirm password/), 'a-new-long-passphrase');
    await userEvent.click(screen.getByRole('button', { name: 'Save the new password' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/auth/password-reset')[0]!.body).toEqual({
        token: 'dnbpw_abcdefghijklmnopqrstuvwxyz',
        password: 'a-new-long-passphrase',
      }),
    );
    expect(await screen.findByText('Your password was changed')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Sign in' })).toHaveAttribute('href', '/login');
  });

  it('a used or expired link says so', async () => {
    window.location.hash = '#token=dnbpw_abcdefghijklmnopqrstuvwxyz';
    mockFetch([
      me,
      {
        method: 'POST',
        path: '/api/auth/password-reset',
        handler: () =>
          json(404, { error: { code: 'NOT_FOUND', message: 'This link is invalid, already used or expired.' } }),
      },
    ]);
    renderWithProviders(<ResetPasswordPage />, { route: '/reset-password' });
    await userEvent.type(await screen.findByLabelText(/^New password/), 'a-new-long-passphrase');
    await userEvent.type(screen.getByLabelText(/^Confirm password/), 'a-new-long-passphrase');
    await userEvent.click(screen.getByRole('button', { name: 'Save the new password' }));
    expect(await screen.findByText(/already used or expired/)).toBeInTheDocument();
  });
});

describe('Who may sign up (allowed domains)', () => {
  it('saves the list as domains; a shared provider without any gets a warning', async () => {
    const m = mockFetch([
      me,
      { method: 'PATCH', path: '/api/identity-providers/idp_g', handler: () => ({ ok: true }) },
    ]);
    const onSaved = vi.fn();
    renderWithProviders(<AllowedDomainsCard idpId="idp_g" domains={[]} limit="needed" canEdit onSaved={onSaved} />);
    expect(await screen.findByText('Nobody can sign up through this provider yet')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Save domains' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/^Allowed email domains/), 'example.com,  example.de');
    await userEvent.click(screen.getByRole('button', { name: 'Save domains' }));
    await waitFor(() =>
      expect(m.find('PATCH', '/api/identity-providers/idp_g')[0]!.body).toEqual({
        allowedDomains: ['example.com', 'example.de'],
      }),
    );
    expect(onSaved).toHaveBeenCalled();
  });

  it('shows a refused domain next to the field', async () => {
    mockFetch([
      me,
      {
        method: 'PATCH',
        path: '/api/identity-providers/idp_g',
        handler: () => fieldError('allowedDomains.0', 'Enter a domain such as example.com'),
      },
    ]);
    renderWithProviders(<AllowedDomainsCard idpId="idp_g" domains={['corp.example']} canEdit onSaved={() => {}} />);
    expect(screen.queryByText('Nobody can sign up through this provider yet')).not.toBeInTheDocument();
    await userEvent.clear(await screen.findByLabelText(/^Allowed email domains/));
    await userEvent.type(screen.getByLabelText(/^Allowed email domains/), 'not a domain');
    await userEvent.click(screen.getByRole('button', { name: 'Save domains' }));
    expect(await screen.findByText('Enter a domain such as example.com')).toBeInTheDocument();
  });

  it('is read-only for everyone but super admins', async () => {
    mockFetch([me]);
    renderWithProviders(
      <AllowedDomainsCard idpId="idp_g" domains={['corp.example']} canEdit={false} onSaved={() => {}} />,
    );
    expect(await screen.findByLabelText(/^Allowed email domains/)).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Save domains' })).not.toBeInTheDocument();
  });
});
