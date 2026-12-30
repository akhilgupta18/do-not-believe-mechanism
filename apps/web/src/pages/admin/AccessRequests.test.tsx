import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session } from '../../test/utils';
import type { PortalApp, AppDetail } from '../../lib/types';
import AccessRequestsPage from './AccessRequests';
import { MyRequests, RequestAccessModal } from '../../components/RequestAccess';
import { AccessRequestsCard } from '../../components/AccessRequestsCard';

afterEach(() => vi.unstubAllGlobals());
const req = (o: object = {}) => ({
  id: 'areq_1',
  status: 'pending',
  reason: 'Incident #123',
  minutes: 240,
  readOnly: false,
  createdAt: new Date().toISOString(),
  mine: false,
  user: { id: 'usr_bob', email: 'bob@corp.test', displayName: 'Bob' },
  application: { id: 'app_g', name: 'Grafana' },
  decidedBy: null,
  decidedAt: null,
  note: null,
  startsAt: null,
  expiresAt: null,
  ...o,
});

describe('Access requests (console)', () => {
  it('approves for less time than asked, with a note', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/access-requests', handler: () => ({ items: [req(), req({ id: 'areq_2', mine: true })] }) },
      { method: 'POST', path: '/api/access-requests/areq_1/approve', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<AccessRequestsPage />, { route: '/admin/access-requests?id=areq_1' });
    expect(await screen.findAllByText('Incident #123', { selector: 'p' })).toHaveLength(2);
    expect(screen.getByText(/Your own request: another approver decides/)).toBeInTheDocument();
    await userEvent.click(screen.getAllByRole('button', { name: 'Approve' })[0]!);
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).queryByRole('option', { name: '8 hours' })).toBeNull(); // never more than asked
    await userEvent.selectOptions(within(dialog).getByRole('combobox'), '60');
    await userEvent.type(within(dialog).getByRole('textbox'), 'One hour is enough');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(m.find('POST', '/api/access-requests/areq_1/approve')).toHaveLength(1));
    expect(m.find('POST', '/api/access-requests/areq_1/approve')[0]!.body).toEqual({
      minutes: 60,
      note: 'One hour is enough',
    });
  });

  it.each([
    [
      'its rules',
      ['with MFA, from registered devices', 'with phishing-resistant MFA'],
      /still need to come: with MFA, from registered devices; or with phishing-resistant MFA\./,
    ],
    ['no rule of its own', [], /the way the organization asks for apps like this one/],
  ])('the approver sees what still counts: %s', async (_n, requirements, text) => {
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/access-requests', handler: () => ({ items: [req({ requirements })] }) },
    ]);
    renderWithProviders(<AccessRequestsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    expect(await screen.findByRole('dialog')).toHaveTextContent(text);
  });

  it('denies, and ends active access', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/access-requests',
        handler: (c) => ({
          items: c.url.includes('approved')
            ? [req({ status: 'approved', expiresAt: '2026-12-17T14:00:00Z', decidedBy: 'carol@corp.test' })]
            : [req()],
        }),
      },
      { method: 'POST', path: '/api/access-requests/areq_1/deny', handler: () => ({ ok: true }) },
      { method: 'POST', path: '/api/access-requests/areq_1/end', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(<AccessRequestsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Deny' }));
    await userEvent.type(within(await screen.findByRole('dialog')).getByRole('textbox'), 'Use the report');
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Deny' }));
    await waitFor(() =>
      expect(m.find('POST', '/api/access-requests/areq_1/deny')[0]?.body).toEqual({ note: 'Use the report' }),
    );
    await userEvent.click(screen.getByRole('tab', { name: 'Active' }));
    expect(await screen.findByText(/approved by carol@corp.test/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'End now' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'End now' }));
    await waitFor(() => expect(m.find('POST', '/api/access-requests/areq_1/end')).toHaveLength(1));
  });
});

const app = (o: Partial<PortalApp> = {}): PortalApp => ({
  id: 'app_g',
  name: 'Grafana',
  description: '',
  icon: '',
  appType: 'web',
  sensitivity: 'medium',
  environment: 'production',
  alias: 'grafana',
  entitled: false,
  status: 'denied',
  decision: { outcome: 'DENY', code: 'NOT_ENTITLED', reasons: [], remediation: [] } as never,
  requests: { maxMinutes: 480 },
  request: null,
  ...o,
});

describe('Asking for an app (portal)', () => {
  it('sends a reason and a duration no longer than the app allows', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { method: 'POST', path: '/api/portal/apps/app_g/requests', handler: () => ({ id: 'areq_9', status: 'pending' }) },
    ]);
    const done = vi.fn();
    renderWithProviders(<RequestAccessModal app={app()} onClose={() => {}} onDone={done} />);
    await userEvent.click(screen.getByRole('button', { name: 'Send request' }));
    expect(await screen.findByText(/at least a few words/)).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: '1 day' })).toBeNull();
    await userEvent.type(screen.getByRole('textbox'), 'Incident #123: dashboards');
    await userEvent.selectOptions(screen.getByRole('combobox'), '120');
    await userEvent.click(screen.getByRole('checkbox'));
    await userEvent.click(screen.getByRole('button', { name: 'Send request' }));
    await waitFor(() => expect(done).toHaveBeenCalled());
    expect(m.find('POST', '/api/portal/apps/app_g/requests')[0]!.body).toEqual({
      reason: 'Incident #123: dashboards',
      minutes: 120,
      readOnly: true,
    });
  });
  it('apps that take no requests explain whom to ask; a waiting request says so', () => {
    mockFetch([{ path: '/api/auth/session', handler: () => session() }]);
    const { unmount } = renderWithProviders(
      <RequestAccessModal
        app={app({ requests: null })}
        supportContact="it@corp.test"
        onClose={() => {}}
        onDone={() => {}}
      />,
    );
    expect(screen.getByText(/contact the app owner or it@corp.test/)).toBeInTheDocument();
    unmount();
    renderWithProviders(
      <RequestAccessModal
        app={app({ request: { id: 'r', status: 'pending', minutes: 60, expiresAt: null } })}
        onClose={() => {}}
        onDone={() => {}}
      />,
    );
    expect(screen.getByText(/You asked for 1 hour/)).toBeInTheDocument();
  });
  it('lists my requests and ends temporary access early', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/portal/requests',
        handler: () => ({
          items: [
            req({ status: 'approved', expiresAt: '2026-12-17T14:00:00Z' }),
            req({ id: 'areq_3', status: 'denied', note: 'No' }),
          ],
        }),
      },
      { method: 'POST', path: '/api/portal/requests/areq_1/withdraw', handler: () => ({ ok: true }) },
    ]);
    const reload = vi.fn();
    renderWithProviders(<MyRequests reloadApps={reload} />);
    expect(await screen.findByText('Not approved')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'End now' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'End now' }));
    await waitFor(() => expect(reload).toHaveBeenCalled());
    expect(m.find('POST', '/api/portal/requests/areq_1/withdraw')).toHaveLength(1);
  });
});

describe('Access requests on the app page', () => {
  it('owners switch requests on and set the longest time', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { method: 'PATCH', path: '/api/apps/app_g', handler: () => ({ ok: true }) },
    ]);
    const changed = vi.fn();
    renderWithProviders(
      <AccessRequestsCard
        app={{ id: 'app_g', requests_enabled: true, request_max_minutes: 480 } as AppDetail}
        editable
        onChange={changed}
      />,
    );
    await userEvent.selectOptions(screen.getByLabelText('Longest time'), '1440');
    await waitFor(() => expect(m.find('PATCH', '/api/apps/app_g')[0]?.body).toEqual({ requestMaxMinutes: 1440 }));
    await userEvent.click(screen.getByRole('switch'));
    await waitFor(() => expect(m.find('PATCH', '/api/apps/app_g')[1]?.body).toEqual({ requestsEnabled: false }));
    expect(changed).toHaveBeenCalledTimes(2);
  });
  it('on a live app an owner can only narrow: not switch requests on, nor allow a longer time', async () => {
    mockFetch([{ path: '/api/auth/session', handler: () => session() }]);
    const { unmount } = renderWithProviders(
      <AccessRequestsCard
        app={{ id: 'app_g', requests_enabled: false, request_max_minutes: 480 } as AppDetail}
        editable
        widen={false}
        onChange={() => {}}
      />,
    );
    expect(screen.getByRole('switch')).toBeDisabled();
    expect(screen.getByText(/a security admin switches requests on/)).toBeInTheDocument();
    unmount();
    renderWithProviders(
      <AccessRequestsCard
        app={{ id: 'app_g', requests_enabled: true, request_max_minutes: 240, sensitivity: 'critical' } as AppDetail}
        editable
        widen={false}
        onChange={() => {}}
      />,
    );
    expect(screen.getByRole('switch')).toBeEnabled();
    expect(
      Array.from((screen.getByLabelText('Longest time') as HTMLSelectElement).options, (o) => Number(o.value)),
    ).toEqual([15, 30, 60, 120, 240]);
    expect(screen.getByText(/only a security admin approves/)).toBeInTheDocument();
  });
});
