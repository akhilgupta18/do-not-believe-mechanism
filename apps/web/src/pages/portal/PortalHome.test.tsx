import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useLocation } from 'react-router-dom';
import { App } from '../../App';
import { json, mockFetch, renderWithProviders, session, user } from '../../test/utils';

afterEach(() => vi.unstubAllGlobals());

const decision = {
  outcome: 'DENY', code: 'DEVICE_POSTURE_FAILED', obligations: {},
  reasons: ['Engineering → source code & dashboards requires a healthy device.', 'Your device failed security checks: disk encryption.'],
  remediation: ['Turn on BitLocker, then re-run the posture check.'],
};

describe('Portal', () => {
  it('shows plain-language denial reasons, remediation and a fix CTA after a 403', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ isAdmin: false, user: user({ id: 'usr_bob', displayName: 'Bob Finance', email: 'bob@demo.dnb.local', roles: ['user'], permissions: ['portal:use'], authStrength: 'mfa' }) }) },
      { path: '/api/portal/me', handler: () => ({
        user: { id: 'usr_bob', email: 'bob@demo.dnb.local', displayName: 'Bob Finance', groups: ['Finance'], authStrength: 'mfa' },
        device: { id: 'dev_bob_win', name: "Bob's ThinkPad", osType: 'windows', osVersion: '10.0.22631', managed: true, posture: 'blocked', failedChecks: ['disk_encryption'], lastCheckinAt: new Date().toISOString(), checks: [] },
        requiredActions: [{ kind: 'fix_posture', title: 'Fix your device posture', description: 'Some security checks failed on this device.' }],
        demoCountry: null,
      }) },
      { path: '/api/portal/apps', handler: () => ({ items: [
        { id: 'app_gitlab', name: 'GitLab', description: 'Source code and CI/CD', icon: '🦊', appType: 'web', sensitivity: 'high', environment: 'production', alias: 'gitlab', entitled: true, status: 'action_required', decision },
        { id: 'app_payroll', name: 'Payroll', description: 'Payroll', icon: '💶', appType: 'web', sensitivity: 'critical', environment: 'production', alias: 'payroll', entitled: false, status: 'denied', decision: { ...decision, code: 'NOT_ENTITLED' } },
      ] }) },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      { method: 'POST', path: '/api/portal/apps/app_gitlab/access', handler: () => json(403, { error: { code: 'DEVICE_POSTURE_FAILED', message: decision.reasons[1], details: decision, requestId: 'req-deny-1' } }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<App />, { route: '/portal' });

    expect(await screen.findByText('Fix your device posture')).toBeInTheDocument();
    const card = await screen.findByRole('button', { name: /Open GitLab — Action required/ });
    expect(screen.queryByRole('button', { name: /Payroll/ })).not.toBeInTheDocument();

    await u.click(card);
    const dialog = await screen.findByRole('dialog', { name: "You can't open GitLab right now" });
    expect(m.find('POST', '/api/portal/apps/app_gitlab/access')[0]!.headers['x-csrf-token']).toBe('csrf-test-token');
    const reasons = within(dialog).getByRole('list', { name: 'Reasons' });
    expect(within(reasons).getByText(/failed security checks: disk encryption/)).toBeInTheDocument();
    const fixes = within(dialog).getByRole('list', { name: 'How to fix' });
    expect(within(fixes).getByText(/Turn on BitLocker/)).toBeInTheDocument();
    expect(within(dialog).getByText('Reference: req-deny-1')).toBeInTheDocument();
    expect(within(dialog).getByRole('link', { name: /How to fix: go to My device/ })).toHaveAttribute('href', '/portal/device');

    // Esc closes the dialog.
    await u.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    // Not-entitled apps appear behind the toggle with request guidance.
    await u.click(screen.getByRole('switch', { name: /Show apps I can't access/ }));
    await u.click(screen.getByRole('button', { name: /Request access to Payroll/ }));
    expect(await screen.findByRole('dialog', { name: 'Request access to Payroll' })).toBeInTheDocument();
  });

  it('"Verify with MFA" signs in again and comes straight back to the app that asked for it', async () => {
    let signedIn = true;
    const mfaDecision = { outcome: 'REQUIRE_MFA', code: 'MFA_REQUIRED', obligations: {}, reasons: ['This app requires multi-factor authentication (MFA).'], remediation: ['Complete the MFA prompt to continue.'] };
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => (signedIn ? session({ isAdmin: false, user: user({ roles: ['user'], permissions: ['portal:use'], authStrength: 'password' }) }) : session({ user: null, isAdmin: false })) },
      { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
      { path: '/api/portal/me', handler: () => ({ user: { id: 'u', email: 'bob@demo.dnb.local', displayName: 'Bob', groups: [], authStrength: 'password' }, device: null, requiredActions: [], demoCountry: null }) },
      { path: '/api/portal/apps', handler: () => ({ items: [{ id: 'app_gitlab', name: 'GitLab', description: '', icon: '', appType: 'web', sensitivity: 'high', environment: 'production', alias: 'gitlab', entitled: true, status: 'action_required', decision: mfaDecision }] }) },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      { method: 'POST', path: '/api/portal/apps/app_gitlab/access', handler: () => json(401, { error: { code: 'MFA_REQUIRED', message: 'MFA required', details: mfaDecision } }) },
      { method: 'POST', path: '/api/auth/logout', handler: () => { signedIn = false; return { ok: true }; } },
    ]);
    const u = userEvent.setup();
    const Where = () => { const l = useLocation(); return <output data-testid="where">{l.pathname + l.search}</output>; };
    renderWithProviders(<><App /><Where /></>, { route: '/portal' });
    await u.click(await screen.findByRole('button', { name: /Open GitLab/ }));
    await u.click(await screen.findByRole('button', { name: 'Verify with MFA' }));
    expect(await screen.findByRole('heading', { name: /Sign in/ })).toBeInTheDocument();
    expect(m.find('POST', '/api/auth/logout')).toHaveLength(1);
    // The sign-in page carries the way back to this app (re-run the launch after MFA).
    const where = new URL(screen.getByTestId('where').textContent!, 'http://x');
    expect(where.pathname).toBe('/login');
    expect(where.searchParams.get('next')).toBe('/portal?launch=gitlab');
  });
});
