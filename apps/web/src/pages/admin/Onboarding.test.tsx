import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import OnboardingPage from './Onboarding';
import { mockFetch, renderWithProviders, session } from '../../test/utils';
import type { Onboarding } from '../../lib/types';

afterEach(() => vi.unstubAllGlobals());

const data: Onboarding = {
  completed: 3,
  total: 8,
  percent: 38,
  nextStep: 'identity',
  organization: { name: 'Acme Corp (demo)', domain: 'demo.dnb.local' },
  steps: [
    {
      key: 'organization',
      title: 'Create your organization',
      description: 'Name your organization.',
      href: '/admin/onboarding/organization',
      help: 'The domain is used to suggest who belongs.',
      status: 'complete',
      automatic: true,
    },
    {
      key: 'identity',
      title: 'Connect your identity provider',
      description: 'Let people sign in with Okta.',
      href: '/admin/identity-providers/new',
      help: 'Check that the redirect URI is registered in your IdP exactly.',
      status: 'todo',
      automatic: false,
    },
    {
      key: 'users',
      title: 'Invite users',
      description: 'Invite at least one other person.',
      href: '/admin/users',
      help: 'Groups drive policies.',
      status: 'complete',
      automatic: true,
    },
    {
      key: 'connector',
      title: 'Deploy your first connector',
      description: 'Run a connector.',
      href: '/admin/connectors',
      help: 'Make sure it can reach the control plane over HTTPS (port 443).',
      status: 'todo',
      automatic: false,
    },
    {
      key: 'application',
      title: 'Register a private application',
      description: 'Publish an app.',
      href: '/admin/apps/new',
      help: 'Use Test connectivity.',
      status: 'complete',
      automatic: true,
    },
    {
      key: 'policy',
      title: 'Create an access policy',
      description: 'Decide who can reach the app.',
      href: '/admin/policies/new',
      help: 'Start from a template.',
      status: 'todo',
      automatic: false,
    },
    {
      key: 'test_access',
      title: 'Test access as a user',
      description: 'Open the portal.',
      href: '/portal',
      help: 'The portal tells you why.',
      status: 'todo',
      automatic: false,
    },
    {
      key: 'audit',
      title: 'Review the audit log',
      description: 'See every event.',
      href: '/admin/audit',
      help: 'Use Verify integrity.',
      status: 'todo',
      automatic: false,
    },
  ],
};

describe('Onboarding checklist', () => {
  it('renders progress, steps with status and Go links, and collapsible troubleshooting', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/onboarding', handler: () => data },
      { method: 'POST', path: '/api/onboarding/identity/complete', handler: () => ({ ok: true }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<OnboardingPage />);

    const bar = await screen.findByRole('progressbar', { name: 'Onboarding progress' });
    expect(bar).toHaveAttribute('aria-valuenow', '38');
    expect(screen.getByText('38%')).toBeInTheDocument();
    expect(screen.getByText(/3 of 8 steps/)).toBeInTheDocument();

    const list = screen.getByRole('list', { name: 'Onboarding steps' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(8);

    const connector = screen.getByTestId('step-connector');
    expect(within(connector).getByRole('heading', { name: /Deploy your first connector/ })).toBeInTheDocument();
    expect(within(connector).getByText('To do')).toBeInTheDocument();
    expect(within(connector).getByRole('link', { name: 'Go' })).toHaveAttribute('href', '/admin/connectors');

    const org = screen.getByTestId('step-organization');
    expect(within(org).getByText('Complete (detected)')).toBeInTheDocument();
    expect(within(org).getByLabelText('Organization name')).toHaveValue('Acme Corp (demo)');

    // Troubleshooting is collapsed until requested.
    expect(screen.queryByText(/reach the control plane over HTTPS/)).not.toBeInTheDocument();
    const toggle = within(connector).getByRole('button', { name: /Troubleshooting/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await u.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText(/reach the control plane over HTTPS/)).toBeInTheDocument();

    // Manual steps can be marked complete.
    await u.click(within(screen.getByTestId('step-identity')).getByRole('button', { name: 'Mark complete' }));
    expect(m.find('POST', '/api/onboarding/identity/complete')).toHaveLength(1);
  });
});

describe('Create your organization', () => {
  it('saves the name and the primary email domain', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/onboarding', handler: () => data },
      { method: 'PUT', path: '/api/onboarding/organization', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<OnboardingPage />);
    const u = userEvent.setup();
    const domain = await screen.findByLabelText(/primary email domain/i);
    expect(screen.getByText(/verify the domain in Settings → Email domains/)).toBeInTheDocument();
    await u.clear(domain);
    await u.type(domain, 'acme.example');
    await u.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(m.calls.find((c) => c.method === 'PUT')?.body).toEqual({
        name: 'Acme Corp (demo)',
        domain: 'acme.example',
      }),
    );
  });
});
