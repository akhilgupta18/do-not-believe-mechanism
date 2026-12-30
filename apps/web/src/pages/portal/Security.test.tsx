import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import SecurityPage from './Security';
import { json, mockFetch, renderWithProviders, session, user } from '../../test/utils';

afterEach(() => vi.unstubAllGlobals());

/** Replacing the authenticator app needs a recent sign-in with a second factor. What is said to someone who doesn't have one? */
async function refused(mfaVouched: boolean) {
  mockFetch([
    { path: '/api/auth/session', handler: () => session({ user: user({ authStrength: 'mfa', mfaVouched }) }) },
    { path: '/api/auth/passkeys', handler: () => ({ items: [], reauthMinutes: 30 }) },
    { path: '/api/auth/mfa/status', handler: () => ({ enrolled: true, available: true, needsSetupLink: false }) },
    { path: '/api/auth/sso-link', handler: () => ({ linked: null, providers: [] }) },
    {
      method: 'POST',
      path: '/api/auth/mfa/enroll',
      handler: () => json(403, { error: { code: 'REAUTH_REQUIRED', message: 'again' } }),
    },
  ]);
  renderWithProviders(<SecurityPage />);
  await userEvent.setup().click(await screen.findByRole('button', { name: 'Replace' }));
}

describe('a change that needs a recent second factor', () => {
  it('offers to sign in again', async () => {
    await refused(false);
    expect(await screen.findByText('Please sign in again first')).toBeInTheDocument();
  });
  it("but not where the company's sign-in can never be enough: it says what is", async () => {
    await refused(true);
    expect(await screen.findByText("Your company's sign-in is not enough for this")).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sign in again' })).not.toBeInTheDocument();
  });
});
