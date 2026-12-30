import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AppWizardPage, { validateStep } from './AppWizard';
import { mockFetch, renderWithProviders, session } from '../../test/utils';

afterEach(() => vi.unstubAllGlobals());

function setup() {
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    {
      path: '/api/users',
      handler: () => ({
        items: [
          {
            id: 'usr_admin',
            email: 'admin@demo.dnb.local',
            display_name: 'Ada Admin',
            status: 'active',
            groups: [],
            roles: ['super_admin'],
            device_count: 1,
          },
        ],
        total: 1,
      }),
    },
    {
      path: '/api/connector-groups',
      handler: () => ({
        items: [
          {
            id: 'cg_hq',
            name: 'HQ Datacenter',
            description: '',
            location: 'Frankfurt',
            created_at: '',
            enroll_token_expires_at: null,
            connectors: [],
            app_count: 3,
            health: 'no_connectors',
          },
        ],
      }),
    },
    {
      path: '/api/groups',
      handler: () => ({
        items: [
          { id: 'grp_eng', name: 'Engineering', description: '', source: 'local', created_at: '', member_count: 2 },
        ],
      }),
    },
  ]);
  renderWithProviders(<AppWizardPage />);
  return userEvent.setup();
}

describe('App onboarding wizard', () => {
  it('validates each step, defaults the port per type and previews the alias', async () => {
    const u = setup();
    expect(await screen.findByRole('heading', { name: 'Choose type' })).toBeInTheDocument();

    // Cannot advance without a type and a name.
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    expect(screen.getByText('Choose what kind of application this is.')).toBeInTheDocument();
    expect(screen.getByText('Give the application a name.')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Choose type' })).toBeInTheDocument();

    await u.click(screen.getByRole('radio', { name: /Web app/ }));
    await u.type(screen.getByLabelText(/Application name/), 'Team Wiki');
    await u.click(screen.getByRole('button', { name: /Continue/ }));

    expect(await screen.findByRole('heading', { name: 'Internal address' })).toBeInTheDocument();
    expect(screen.getByLabelText(/^Port/)).toHaveValue('443');
    expect(screen.getByLabelText(/Public alias/)).toHaveValue('team-wiki');
    expect(screen.getByTestId('alias-preview')).toHaveTextContent(/^https:\/\/team-wiki\.apps\.example\.com\/$/);

    // Invalid host (URL with scheme) blocks the step.
    await u.type(screen.getByLabelText(/Internal hostname/), 'http://wiki.corp.internal/home');
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    expect(screen.getByText(/no http:\/\/ or path/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Internal address' })).toBeInTheDocument();
    expect(screen.getByLabelText(/Internal hostname/)).toHaveAttribute('aria-invalid', 'true');

    // Alias preview follows edits live.
    const alias = screen.getByLabelText(/Public alias/);
    await u.clear(alias);
    await u.type(alias, 'kb');
    expect(screen.getByTestId('alias-preview')).toHaveTextContent(/^https:\/\/kb\.apps\.example\.com\/$/);

    await u.clear(screen.getByLabelText(/Internal hostname/));
    await u.type(screen.getByLabelText(/Internal hostname/), 'wiki.corp.internal');
    await u.click(screen.getByRole('button', { name: /Continue/ }));
    expect(await screen.findByRole('heading', { name: 'Owner' })).toBeInTheDocument();

    // Back keeps the entered values.
    await u.click(screen.getByRole('button', { name: /Back/ }));
    expect(screen.getByLabelText(/Internal hostname/)).toHaveValue('wiki.corp.internal');
  });

  it('validateStep enforces host, port and alias rules', () => {
    const base = {
      appType: 'ssh' as const,
      name: 'Bastion',
      description: '',
      host: '10.0.0.4',
      port: '22',
      portTouched: false,
      protocol: 'https',
      alias: 'bastion',
      aliasTouched: false,
      ownerUserId: 'u',
      sensitivity: null,
      connectorGroupId: '',
      groupIds: [],
      templateId: 'x',
      skipAccess: false,
    };
    expect(validateStep(1, base)).toEqual({});
    expect(validateStep(1, { ...base, host: 'bad host' })).toHaveProperty('internalHost');
    expect(validateStep(1, { ...base, port: '70000' })).toHaveProperty('internalPort');
    expect(validateStep(1, { ...base, alias: 'Bad_Alias' })).toHaveProperty('publicAlias');
    expect(validateStep(3, base)).toHaveProperty('sensitivity');
    expect(validateStep(4, base)).toHaveProperty('connectorGroupId');
    expect(validateStep(5, base)).toHaveProperty('groupIds');
    expect(validateStep(5, { ...base, skipAccess: true })).toEqual({});
  });
});
