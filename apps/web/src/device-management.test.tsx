import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session } from './test/utils';
import { IntegrationsCard } from './components/IntegrationsCard';

afterEach(() => vi.unstubAllGlobals());
const who = { path: '/api/auth/session', handler: () => session() };
const host = (o: object) => ({
  host_id: 'w1',
  hostname: 'PC1',
  serial_number: 'S1',
  platform: 'Windows',
  last_seen_at: null,
  state: 'running',
  managed: true,
  compliant: true,
  encrypted: true,
  device_id: null,
  ...o,
});

describe('Intune and Jamf', () => {
  it.each([
    [
      'intune',
      'Entra tenant ID',
      '11111111-2222-4333-8444-555555555555',
      /DeviceManagementManagedDevices.Read.All/,
      'Application (client) ID',
    ],
    ['jamf', 'Jamf Pro server', 'acme.jamfcloud.com', /Read Computers/, 'Client ID'],
  ] as const)(
    '%s: connected with what it needs, then the computers',
    async (provider, where, region, rights, idLabel) => {
      let items: object[] = [];
      const m = mockFetch([
        who,
        { path: '/api/integrations', handler: () => ({ items }) },
        {
          method: 'POST',
          path: '/api/integrations/connect',
          handler: () => {
            items = [
              {
                id: 'i1',
                name: 'MDM',
                kind: 'mdm',
                provider,
                region,
                enabled: true,
                last_event_at: null,
                events_total: 0,
                webhookUrl: null,
                hosts: 3,
                linked: 0,
              },
            ];
            return { id: 'i1', computers: 3 };
          },
        },
        {
          path: '/api/integrations/i1/hosts',
          handler: () => ({
            hosts: [
              host({}),
              host({ host_id: 'w2', hostname: 'PC2', compliant: false }),
              host({ host_id: 'w3', hostname: 'PC3', managed: false }),
            ],
            devices: [],
            suggestions: [],
          }),
        },
      ]);
      renderWithProviders(<IntegrationsCard canWrite />);
      await userEvent.click(await screen.findByRole('button', { name: 'Connect a service' }));
      await userEvent.selectOptions(screen.getByLabelText('Product'), provider);
      expect(screen.getByText(rights)).toBeInTheDocument();
      await userEvent.type(screen.getByLabelText(/^Name/), 'MDM');
      await userEvent.type(screen.getByLabelText(new RegExp(`^${where}`)), region);
      await userEvent.type(screen.getByLabelText(new RegExp(`^${idLabel.replace(/[()]/g, '.')}`)), 'c'.repeat(12));
      await userEvent.type(screen.getByLabelText(/^Client secret/), 's'.repeat(24));
      await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
      await waitFor(() =>
        expect(m.find('POST', '/api/integrations/connect')[0]?.body).toEqual({
          name: 'MDM',
          key: { provider, region, clientId: 'c'.repeat(12), secret: 's'.repeat(24) },
        }),
      );
      const list = await screen.findByRole('list', { name: 'Computers' });
      expect(
        within(list)
          .getAllByRole('listitem')
          .map((x) => /Not managed|Not compliant|Managed/.exec(x.textContent!)![0]),
      ).toEqual(['Managed', 'Not compliant', 'Not managed']);
      expect(screen.getByText(/counts as managed for as long as it is managed there/)).toBeInTheDocument();
    },
  );
  it('a refused key is said, and the window stays', async () => {
    mockFetch([
      who,
      { path: '/api/integrations', handler: () => ({ items: [] }) },
      {
        method: 'POST',
        path: '/api/integrations/connect',
        handler: () =>
          json(400, {
            error: {
              code: 'VALIDATION_FAILED',
              message: "The connection doesn't work, and was not saved. The service refuses the key (HTTP 401).",
              details: { fields: [{ path: 'secret', message: 'x' }] },
            },
          }),
      },
    ]);
    renderWithProviders(<IntegrationsCard canWrite />);
    await userEvent.click(await screen.findByRole('button', { name: 'Connect a service' }));
    await userEvent.selectOptions(screen.getByLabelText('Product'), 'jamf');
    await userEvent.type(screen.getByLabelText(/^Name/), 'J');
    await userEvent.type(screen.getByLabelText(/^Jamf Pro server/), 'a.test');
    await userEvent.type(screen.getByLabelText(/^Client ID/), 'abc');
    await userEvent.type(screen.getByLabelText(/^Client secret/), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Connect' }));
    expect(await screen.findByText(/refuses the key/)).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});
