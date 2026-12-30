import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { json, mockFetch, renderWithProviders, session } from '../test/utils';
import type { UpdateStatus } from '../lib/types';
import { UpdateNotice, UpdatesCard } from './UpdatesCard';

const adv = { id: 'DNB-2026-001', severity: 'high' as const, summary: 'Something bad.', fixed: '0.2.0' };
const status = (o: Partial<UpdateStatus> = {}) => ({
  version: '0.1.2',
  latest: '0.2.0',
  newer: [{ version: '0.2.0', date: '2026-12-10', notes: ['Better'] }],
  supported: true,
  advisories: [],
  information: { generatedAt: new Date().toISOString(), ageDays: 0, stale: false },
  automatic: false,
  lastCheck: null,
  connectors: [],
  ...o,
});
const none = { latest: null, newer: [], supported: null, information: null };
const mock = (s: unknown, ...more: Parameters<typeof mockFetch>[0]) =>
  mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/updates', handler: () => s },
    ...more,
  ]);
afterEach(() => vi.unstubAllGlobals());

describe('UpdatesCard', () => {
  it('shows a newer release with its notes', async () => {
    mock(status());
    renderWithProviders(<UpdatesCard />);
    expect(await screen.findByText('0.2.0 is available')).toBeInTheDocument();
    expect(screen.getByText('Better')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Check now' })).toBeNull();
  });
  it('shows vulnerabilities of the API and of older connectors, with what to do', async () => {
    mock(
      status({
        advisories: [adv],
        connectors: [{ name: 'hq-1', version: '0.1.0', latest: '0.2.0', supported: false, advisories: [adv] }],
      } as never),
    );
    renderWithProviders(<UpdatesCard />);
    expect(await screen.findByText('Known vulnerability')).toBeInTheDocument();
    expect(screen.getByText(/Upgrade to 0\.2\.0 or later/)).toBeInTheDocument();
    expect(screen.getByText(/hq-1: 0\.1\.0, known vulnerability: DNB-2026-001/)).toBeInTheDocument();
  });
  it('imports the file an administrator chooses, and says why one is refused', async () => {
    let n = 0;
    const m = mock(status(none), {
      method: 'POST',
      path: '/api/updates/import',
      handler: () =>
        n++ ? status() : json(400, { error: { code: 'VALIDATION_FAILED', message: 'The signature is not valid.' } }),
    });
    renderWithProviders(<UpdatesCard />);
    expect(await screen.findByText('No release information yet')).toBeInTheDocument();
    const file = new File(['{"payload":"x"}'], 'dnb-releases.json', { type: 'application/json' });
    await userEvent.upload(screen.getByLabelText('Release file'), file);
    expect(await screen.findByText(/signature is not valid/)).toBeInTheDocument();
    await userEvent.upload(screen.getByLabelText('Release file'), file);
    expect(await screen.findByText('Release information is up to date')).toBeInTheDocument();
    expect(m.find('POST', '/api/updates/import')[1]!.body).toEqual({ file: '{"payload":"x"}' });
  });
  it('checks now when the operator turned checks on, and shows a failure', async () => {
    const bad = status({
      automatic: true,
      lastCheck: { at: new Date().toISOString(), error: 'Could not fetch the release file: HTTP 404' },
      information: { generatedAt: '2026-01-01T00:00:00Z', ageDays: 300, stale: true },
    });
    const m = mock(bad, { method: 'POST', path: '/api/updates/check', handler: () => bad });
    renderWithProviders(<UpdatesCard />);
    expect(await screen.findByText('The last automatic check failed')).toBeInTheDocument();
    expect(screen.queryByText('The check failed')).toBeNull();
    expect(screen.getByText('The release information is 300 days old')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Check now' }));
    await waitFor(() => expect(m.find('POST', '/api/updates/check')).toHaveLength(1));
    expect(await screen.findByText('The check failed')).toBeInTheDocument();
  });
});

describe('UpdateNotice (Overview)', () => {
  const show = (o: Partial<UpdateStatus>) => renderWithProviders(<UpdateNotice s={status(o)} />);
  it('speaks up for a vulnerability or an unsupported version, not for a merely newer one', () => {
    mock(status());
    const a = show({ advisories: [adv] });
    expect(screen.getByText(/0\.1\.2\) has a known vulnerability/)).toBeInTheDocument();
    a.unmount();
    const b = show({ supported: false });
    expect(screen.getByText('Version 0.1.2 is no longer supported')).toBeInTheDocument();
    b.unmount();
    show({});
    expect(screen.queryByText('Version and updates')).toBeNull();
  });
});
