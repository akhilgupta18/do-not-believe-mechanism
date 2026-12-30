import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DEFAULT_DEEPER } from '@dnb/policy';
import SettingsPage from '../pages/admin/Settings';
import { mockFetch, renderWithProviders, session } from '../test/utils';

afterEach(() => vi.unstubAllGlobals());
const setup = (posture = {}) => {
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/onboarding', handler: () => ({ organization: { name: 'Acme', domain: null }, steps: [] }) },
    {
      path: '/api/settings',
      handler: () => ({
        tenant: { name: 'Acme', slug: 'acme' },
        mtlsConfigured: false,
        session: { ttlMinutes: 480, idleMinutes: 30, accessSessionMinutes: 60 },
        settings: {
          enforceGuardrails: true,
          guardrails: { low: {}, medium: {}, high: {}, critical: {} },
          supportContact: 'IT',
          localLoginEnabled: true,
          recoveryCooloffHours: 24,
          posture: { minOsVersions: {}, maxCheckinAgeMinutes: 1440, ...posture },
        },
      }),
    },
    { method: 'PATCH', path: '/api/settings', handler: () => ({ ok: true }) },
  ]);
  renderWithProviders(<SettingsPage />);
  return m;
};

describe('Settings: deeper checks', () => {
  it("are off at first; switching them on shows their limits, lists every change, and sends them without the server's date", async () => {
    const m = setup({ deeper: { ...DEFAULT_DEEPER, since: '2026-01-01T00:00:00Z' } });
    expect(await screen.findByLabelText('Security updates installed')).toHaveValue('off');
    expect(screen.queryByLabelText('May wait (days)')).toBeNull();
    await userEvent.selectOptions(screen.getByLabelText('Security updates installed'), 'block');
    const days = screen.getByLabelText('May wait (days)');
    await userEvent.clear(days);
    await userEvent.type(days, '14');
    await userEvent.selectOptions(screen.getByLabelText('Only approved administrators'), 'warn');
    await userEvent.type(screen.getByLabelText('Approved accounts'), 'itadmin, %domain admins');
    await userEvent.click(screen.getByRole('button', { name: /Review & save \(4\)/ }));
    const d = await screen.findByRole('dialog');
    for (const t of [
      'Security updates installed: off → block',
      'Security updates may wait: 7 → 14 days',
      'Only approved administrators: off → warn',
      'Approved administrators: itadmin, %domain admins',
    ])
      expect(within(d).getByText(t)).toBeInTheDocument();
    await userEvent.click(within(d).getByRole('button', { name: /Apply 4 changes/ }));
    await waitFor(() => expect(m.find('PATCH', '/api/settings')).toHaveLength(1));
    const { deeper } = (m.find('PATCH', '/api/settings')[0]!.body as { posture: { deeper: object } }).posture;
    expect(deeper).toEqual({
      securityUpdates: { level: 'block', graceDays: 14 },
      localAdmins: { level: 'warn', allowed: ['itadmin', '%domain admins'] },
    });
  });
  it('software names: typed as a list, sent as one; empty, too short or contradicting lists are explained', async () => {
    const m = setup();
    await userEvent.selectOptions(await screen.findByLabelText('Required software installed'), 'block');
    await userEvent.selectOptions(screen.getByLabelText('No forbidden software'), 'warn');
    const save = () => userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
    await save();
    expect(screen.getAllByText('Add at least one name, or switch the check off.')).toHaveLength(2);
    const req = screen.getByLabelText('Required names');
    const forb = screen.getByLabelText('Forbidden names');
    await userEvent.type(req, 'openvpn, curl');
    await userEvent.type(forb, '*');
    await save();
    expect(screen.getByText(/at least 3 letters or digits/)).toBeInTheDocument();
    await userEvent.clear(forb);
    await userEvent.type(forb, 'CURL');
    await save();
    expect(screen.getByText('“CURL” is also required.')).toBeInTheDocument();
    await userEvent.clear(forb);
    await userEvent.type(forb, 'teamviewer*, anydesk');
    await save();
    const d = await screen.findByRole('dialog');
    expect(within(d).getByText('Forbidden software: teamviewer*, anydesk')).toBeInTheDocument();
    await userEvent.click(within(d).getByRole('button', { name: /Apply/ }));
    await waitFor(() =>
      expect(m.find('PATCH', '/api/settings')[0]!.body).toMatchObject({
        posture: {
          deeper: {
            requiredSoftware: { level: 'block', names: ['openvpn', 'curl'] },
            forbiddenSoftware: { level: 'warn', names: ['teamviewer*', 'anydesk'] },
          },
        },
      }),
    );
  });
  it('a half-typed value of a check that is switched off again does not block saving, and is not saved', async () => {
    const m = setup();
    await userEvent.selectOptions(await screen.findByLabelText('No forbidden software'), 'warn');
    await userEvent.type(screen.getByLabelText('Forbidden names'), 'ab');
    await userEvent.selectOptions(screen.getByLabelText('No forbidden software'), 'off');
    await userEvent.selectOptions(screen.getByLabelText('Secure Boot on'), 'warn');
    await userEvent.click(screen.getByRole('button', { name: /Review & save \(1\)/ }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /Apply/ }));
    await waitFor(() =>
      expect(m.find('PATCH', '/api/settings')[0]!.body).toMatchObject({
        posture: { deeper: { secureBoot: { level: 'warn' } } },
      }),
    );
  });
  it("says what macOS and Windows can't do yet, refuses impossible limits, and works with a server that has no such settings", async () => {
    setup();
    await userEvent.selectOptions(await screen.findByLabelText('Screen locks by itself'), 'warn');
    const box = screen.getByRole('checkbox', { name: 'macOS computers' });
    await userEvent.click(box);
    expect(screen.getByText(/can't run these checks on macOS and Windows yet/)).toBeInTheDocument();
    const min = screen.getByLabelText('Locks at most after (minutes)');
    await userEvent.clear(min);
    await userEvent.type(min, '0');
    await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
    expect(await screen.findByText('Whole minutes from 1 to 240.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});
