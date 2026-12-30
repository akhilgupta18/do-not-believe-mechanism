/** Devices → endpoint protection: connecting, linking computers, and when it can't be read. */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { IntegrationsCard } from './components/IntegrationsCard';
import { json, mockFetch, renderWithProviders, session, type Route } from './test/utils';

const S: Route = { path: '/api/auth/session', handler: () => session() };
const dialog = async () => within(await screen.findByRole('dialog'));
beforeEach(() => vi.unstubAllGlobals());
const falcon = (o = {}) => ({
  id: 'intg_1',
  name: 'Falcon',
  kind: 'edr',
  provider: 'crowdstrike',
  region: 'eu-1',
  enabled: true,
  last_event_at: new Date().toISOString(),
  events_total: 1,
  webhookUrl: null,
  hosts: 2,
  linked: 0,
  failures: 0,
  last_error: null,
  ...o,
});
const host = (id: string, o = {}) => ({
  host_id: id,
  hostname: id,
  serial_number: null,
  platform: 'Mac',
  last_seen_at: new Date().toISOString(),
  state: 'running',
  device_id: null,
  ...o,
});

it('connects CrowdStrike: what was refused is said and can be corrected; then the computers are shown and confirmed', async () => {
  let items: object[] = [];
  let good = false;
  let linked = false;
  const m = mockFetch([
    S,
    { path: '/api/integrations', handler: () => ({ items }) },
    {
      method: 'POST',
      path: '/api/integrations/connect',
      handler: () => {
        if (!good)
          return json(400, {
            error: {
              code: 'VALIDATION_FAILED',
              message: "The connection doesn't work, and was not saved. The service refuses the key (HTTP 403).",
              details: { fields: [{ path: 'secret', message: 'x' }] },
            },
          });
        items = [falcon()];
        return { id: 'intg_1', computers: 2 };
      },
    },
    {
      path: '/api/integrations/intg_1/hosts',
      handler: () => ({
        hosts: [host('ALICE-MBP', { device_id: linked ? 'd1' : null }), host('srv', { state: 'contained' })],
        devices: [{ id: 'd1', name: 'MacBook', user_email: 'a@x.test', linkedElsewhere: false, edr_host_id: null }],
        suggestions: linked ? [] : [{ hostId: 'ALICE-MBP', deviceId: 'd1', by: 'serial number' }],
      }),
    },
    {
      method: 'POST',
      path: '/api/integrations/intg_1/links',
      handler: () => {
        linked = true;
        return { ok: true, changed: 1 };
      },
    },
  ]);
  renderWithProviders(<IntegrationsCard canWrite />);
  await userEvent.click(await screen.findByRole('button', { name: 'Connect a service' }));
  const d = await dialog();
  expect(d.getByRole('button', { name: 'Connect' })).toBeDisabled();
  await userEvent.type(d.getByLabelText(/^Name/), 'Falcon');
  await userEvent.selectOptions(d.getByLabelText(/Cloud/), 'eu-1');
  await userEvent.type(d.getByLabelText(/Client ID/), 'a'.repeat(32));
  await userEvent.type(d.getByLabelText(/Client secret/), 's'.repeat(40));
  await userEvent.click(d.getByRole('button', { name: 'Connect' }));
  expect(await d.findByText(/refuses the key/)).toBeInTheDocument();
  good = true;
  await userEvent.click(d.getByRole('button', { name: 'Connect' }));
  expect(await screen.findByText('1 probable match')).toBeInTheDocument();
  expect(m.find('POST', '/api/integrations/connect')[1]!.body).toEqual({
    name: 'Falcon',
    key: { provider: 'crowdstrike', region: 'eu-1', clientId: 'a'.repeat(32), secret: 's'.repeat(40) },
  });
  const l = await dialog();
  expect(l.getByText('Cut off')).toBeInTheDocument();
  await userEvent.click(l.getByRole('button', { name: 'Confirm all 1' }));
  await waitFor(() =>
    expect(m.find('POST', '/api/integrations/intg_1/links')[0]!.body).toEqual({
      links: [{ hostId: 'ALICE-MBP', deviceId: 'd1' }],
    }),
  );
  expect(await l.findByRole('button', { name: 'Unlink' })).toBeInTheDocument();
  await userEvent.click(l.getByRole('button', { name: 'Unlink' }));
  await waitFor(() =>
    expect(m.find('POST', '/api/integrations/intg_1/links')[1]!.body).toEqual({
      links: [{ deviceId: 'd1', hostId: null }],
    }),
  );
}, 30000);
it('Defender asks for the Entra tenant instead of a cloud', async () => {
  const m = mockFetch([
    S,
    { path: '/api/integrations', handler: () => ({ items: [] }) },
    {
      method: 'POST',
      path: '/api/integrations/connect',
      handler: () => json(500, { error: { code: 'INTERNAL', message: 'The server has a problem.' } }),
    },
  ]);
  renderWithProviders(<IntegrationsCard canWrite />);
  await userEvent.click(await screen.findByRole('button', { name: 'Connect a service' }));
  const d = await dialog();
  await userEvent.selectOptions(d.getByLabelText('Product'), 'defender');
  expect(d.queryByLabelText(/Cloud/)).toBeNull();
  expect(d.getByText('Permissions: Alert.Read.All and Machine.Read.All')).toBeInTheDocument();
  for (const [l, v] of [
    [/^Name/, 'D'],
    [/Entra tenant/, 't'],
    [/client\) ID/, 'c'],
    [/Client secret/, 's'],
  ] as [RegExp, string][])
    await userEvent.type(d.getByLabelText(l), v);
  await userEvent.click(d.getByRole('button', { name: 'Connect' }));
  expect(await screen.findByText('The server has a problem.')).toBeInTheDocument();
  expect(m.find('POST', '/api/integrations/connect')[0]!.body).toMatchObject({
    key: { provider: 'defender', region: 't' },
  });
}, 30000);
it("one that can't be read says why; it can be read again, and get a new key; an auditor only looks", async () => {
  const m = mockFetch([
    S,
    {
      path: '/api/integrations',
      handler: () => ({ items: [falcon({ failures: 5, last_error: 'The service refuses the key (HTTP 401).' })] }),
    },
    { method: 'POST', path: '/api/integrations/intg_1/sync', handler: () => ({ ok: true, alerts: 1, hosts: 2 }) },
    { method: 'PUT', path: '/api/integrations/intg_1/key', handler: () => ({ ok: true }) },
    { path: '/api/integrations/intg_1/hosts', handler: () => ({ hosts: [host('h1')], devices: [], suggestions: [] }) },
  ]);
  const a = renderWithProviders(<IntegrationsCard canWrite />);
  expect(await screen.findByText(/refuses the key \(HTTP 401\)/)).toBeInTheDocument();
  expect(screen.getByText("Can't be read")).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'Read now' }));
  expect(await screen.findByText('2 computers, 1 new or changed alerts.')).toBeInTheDocument();
  await userEvent.click(screen.getByRole('button', { name: 'New key' }));
  const d = await dialog();
  expect(d.queryByLabelText(/^Name/)).toBeNull();
  await userEvent.type(d.getByLabelText(/Client ID/), 'b');
  await userEvent.type(d.getByLabelText(/Client secret/), 'n');
  await userEvent.click(d.getByRole('button', { name: 'Save key' }));
  await waitFor(() =>
    expect(m.find('PUT', '/api/integrations/intg_1/key')[0]!.body).toEqual({
      provider: 'crowdstrike',
      region: 'eu-1',
      clientId: 'b',
      secret: 'n',
    }),
  );
  a.unmount();
  renderWithProviders(<IntegrationsCard canWrite={false} />);
  await userEvent.click(await screen.findByRole('button', { name: 'Link computers' }));
  const l = await dialog();
  expect(await l.findByText(/^h1/)).toBeInTheDocument();
  expect(l.queryByLabelText(/Device of/)).toBeNull();
  expect(screen.queryByRole('button', { name: 'New key' })).toBeNull();
}, 30000);
