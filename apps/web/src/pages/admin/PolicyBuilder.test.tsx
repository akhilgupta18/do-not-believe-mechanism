import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { POLICY_TEMPLATES } from '@dnb/policy';
import PolicyBuilderPage from './PolicyBuilder';
import { mockFetch, renderWithProviders, session } from '../../test/utils';

afterEach(() => vi.unstubAllGlobals());

const parseResponse = {
  ok: true,
  understood: ['Effect: allow', 'Who: Finance', 'Apps: Payroll', 'Sign-in: phishing-resistant MFA'],
  warnings: [],
  summary: 'Allow Finance to access Payroll with phishing-resistant MFA.',
  draft: {
    name: 'Allow Finance to access Payroll with security keys',
    description: 'Allow Finance to access Payroll with security keys',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 100,
    subjects: { groups: ['grp_fin'] },
    targets: { applications: ['app_payroll'] },
    conditions: { minAuthStrength: 'phishing_resistant' },
    obligations: {},
  },
};

describe('Policy builder', () => {
  it('updates the English preview live from the simple form and fills the form from natural language', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/groups',
        handler: () => ({
          items: [
            { id: 'grp_eng', name: 'Engineering', description: '', source: 'local', created_at: '', member_count: 2 },
            { id: 'grp_fin', name: 'Finance', description: '', source: 'local', created_at: '', member_count: 1 },
          ],
        }),
      },
      {
        path: '/api/apps',
        handler: () => ({
          items: [
            { id: 'app_gitlab', name: 'GitLab', status: 'published', sensitivity: 'high' },
            { id: 'app_payroll', name: 'Payroll', status: 'published', sensitivity: 'critical' },
          ],
        }),
      },
      {
        path: '/api/users',
        handler: () => ({
          items: [{ id: 'usr_alice', display_name: 'Alice Engineer', email: 'alice@demo.dnb.local' }],
          total: 1,
        }),
      },
      { path: '/api/policies/templates', handler: () => ({ items: POLICY_TEMPLATES }) },
      { method: 'POST', path: '/api/policies/parse', handler: () => parseResponse },
    ]);
    const u = userEvent.setup();
    renderWithProviders(
      <Routes>
        <Route path="/admin/policies/new" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/admin/policies/new' },
    );

    const preview = await screen.findByTestId('policy-preview');
    expect(preview).toHaveTextContent('Choose who this applies to and which applications to see a summary.');

    await u.click(await screen.findByRole('checkbox', { name: /Engineering/ }));
    await u.click(await screen.findByRole('checkbox', { name: /GitLab/ }));
    expect(preview).toHaveTextContent('Allow Engineering to access GitLab from registered devices with MFA.');

    await u.selectOptions(screen.getByLabelText(/Sign-in strength/), 'phishing_resistant');
    await u.click(screen.getByRole('checkbox', { name: 'Require a company-managed device' }));
    expect(preview).toHaveTextContent(
      'Allow Engineering to access GitLab from managed devices from registered devices with phishing-resistant MFA.',
    );

    await u.selectOptions(screen.getByLabelText(/Mode/), 'monitor');
    expect(preview).toHaveTextContent(/^\[Monitor only\]/);

    // Natural language → "Here's what I understood" → Use this.
    await u.type(
      screen.getByLabelText('Policy in plain English'),
      'Allow Finance to access Payroll with security keys',
    );
    await u.click(screen.getByRole('button', { name: 'Translate' }));
    expect(await screen.findByText("Here's what I understood")).toBeInTheDocument();
    expect(within(screen.getByRole('list', { name: 'Understood' })).getByText('Who: Finance')).toBeInTheDocument();
    expect(m.find('POST', '/api/policies/parse')[0]!.body).toEqual({
      text: 'Allow Finance to access Payroll with security keys',
    });

    await u.click(screen.getByRole('button', { name: 'Use this' }));
    expect(screen.getByLabelText(/^Name/)).toHaveValue('Allow Finance to access Payroll with security keys');
    expect(screen.getByRole('checkbox', { name: /Finance/ })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: /Engineering/ })).not.toBeChecked();
    expect(screen.getByRole('checkbox', { name: /Payroll/ })).toBeChecked();
    expect(screen.getByLabelText(/Sign-in strength/)).toHaveValue('phishing_resistant');
    expect(preview).toHaveTextContent('Allow Finance to access Payroll with phishing-resistant MFA.');
  });
});
