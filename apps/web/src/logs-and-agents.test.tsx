/** The request log, what is logged, and what happens when an agent does something unusual. */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route as Path, Routes } from 'react-router-dom';
import { DEFAULT_DEEPER } from '@dnb/policy';
import AgentDetailPage from './pages/admin/AgentDetail';
import AuditPage from './pages/admin/Audit';
import SettingsPage from './pages/admin/Settings';
import { json, mockFetch, renderWithProviders, session, user, type Route } from './test/utils';

const who = (permissions = ['*'], roles = ['user', 'super_admin']): Route => ({
  path: '/api/auth/session',
  handler: () => session({ user: user({ permissions, roles }) }),
});
const line = (seq: number, o = {}) => ({
  seq: String(seq),
  at: '2026-12-01T10:00:00Z',
  user_id: 'u',
  email: 'alice@x.test',
  app_id: 'a',
  app_name: 'Wiki',
  source_ip: '10.0.0.1',
  method: 'GET',
  path: `/page/${seq}`,
  status: 200,
  bytes: '2048',
  ms: 12,
  request_id: `r${seq}`,
  ...o,
});
beforeEach(() => vi.unstubAllGlobals());

describe('Audit log → Requests', () => {
  const open = async (answer: Route['handler'], me = who()) => {
    const m = mockFetch([
      me,
      { path: '/api/request-log', handler: answer },
      { path: '/api/audit', handler: () => ({ items: [], nextCursor: null }) },
      {
        path: '/api/audit/sinks',
        handler: () => ({
          items: [
            {
              id: 's',
              name: 'Splunk',
              url: 'https://s.test',
              format: 'json',
              enabled: true,
              failures: 0,
              lag: 0,
              log: 'requests',
              last_delivery_at: null,
              last_error: null,
            },
          ],
        }),
      },
      { path: '/api/audit/anchors', handler: () => ({ items: [], intervalMinutes: 60 }) },
      { method: 'POST', path: '/api/audit/sinks', handler: () => ({ signingSecret: 'x' }) },
      { method: 'POST', path: '/api/onboarding/audit-reviewed', handler: () => ({}) },
    ]);
    renderWithProviders(<AuditPage />);
    await userEvent.click(await screen.findByRole('tab', { name: 'Requests' }));
    return m;
  };
  it('lists them, goes on with the next ones, and searches and exports with the same filters', async () => {
    const m = await open(({ url }) =>
      url.includes('before=101')
        ? { on: true, days: 30, items: [line(100, { status: 503, bytes: 5, path: '/older' })], nextCursor: null }
        : {
            on: true,
            days: 30,
            items: [line(102), line(101, { status: 404, bytes: 3 * 1024 * 1024 })],
            nextCursor: 101,
          },
    );
    expect(await screen.findByText('GET /page/102')).toBeInTheDocument();
    expect(screen.getByText(/2\.0 KB · 12 ms/)).toBeInTheDocument();
    expect(screen.getByText(/3\.0 MB/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Verify integrity' })).toBeNull();
    expect(screen.getByText('Requests log')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await screen.findByText('GET /older')).toBeInTheDocument();
    expect(screen.getByText('3 requests shown · kept for 30 days')).toBeInTheDocument();
    expect(screen.getByText('End of log')).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText('Search requests'), 'page');
    await userEvent.selectOptions(screen.getByLabelText('Status'), '4');
    await waitFor(() =>
      expect(m.find('GET', '/api/request-log').at(-1)!.url).toMatch(/q=page.*status=4|status=4.*q=page/),
    );
    expect(screen.queryByText('GET /older')).toBeNull();
    expect(screen.getByRole('link', { name: 'Export' }).getAttribute('href')).toMatch(/request-log\/export\?.*q=page/);
  });
  it('switched off: says so, and where to switch it on, to those who can', async () => {
    await open(() => ({ on: false, days: 30, items: [], nextCursor: null }));
    expect(await screen.findByText('Requests are not being logged')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /What is logged/ })).toHaveAttribute('href', '/admin/settings');
  });
  it('an auditor is told who can; a failure says what is wrong and can be tried again', async () => {
    let broken = true;
    await open(
      () =>
        broken
          ? json(500, { error: { code: 'INTERNAL', message: 'The server has a problem.' } })
          : { on: false, days: 30, items: [], nextCursor: null },
      who(['audit:read'], ['user', 'auditor']),
    );
    expect(await screen.findByText(/The server has a problem/)).toBeInTheDocument();
    broken = false;
    await userEvent.click(screen.getByRole('button', { name: /again|retry/i }));
    expect(await screen.findByText(/A super admin can switch it on/)).toBeInTheDocument();
  });
  it('a log system can get the requests', async () => {
    const m = await open(() => ({ on: true, days: 30, items: [], nextCursor: null }));
    await userEvent.click(await screen.findByRole('button', { name: 'Add destination' }));
    const d = within(await screen.findByRole('dialog'));
    await userEvent.type(d.getByLabelText(/Name/), 'S');
    await userEvent.type(d.getByLabelText(/Endpoint URL/), 'https://s.test');
    await userEvent.selectOptions(d.getByLabelText(/Which log/), 'requests');
    await userEvent.click(d.getByRole('button', { name: 'Add destination' }));
    await waitFor(() => expect(m.find('POST', '/api/audit/sinks')[0]!.body).toMatchObject({ log: 'requests' }));
  });
});

it('Settings: switches both logs on; a wrong number of days is refused before it is sent', async () => {
  const m = mockFetch([
    who(),
    { path: '/api/onboarding', handler: () => ({ organization: { name: 'Acme', domain: null }, steps: [] }) },
    {
      path: '/api/settings',
      handler: () => ({
        tenant: { name: 'Acme', slug: 'acme' },
        session: { ttlMinutes: 1, idleMinutes: 1, accessSessionMinutes: 1 },
        settings: {
          enforceGuardrails: true,
          guardrails: {},
          supportContact: 'IT',
          localLoginEnabled: true,
          recoveryCooloffHours: 24,
          requestLog: false,
          requestLogDays: 30,
          readAudit: false,
          posture: { minOsVersions: {}, maxCheckinAgeMinutes: 1440, deeper: DEFAULT_DEEPER },
        },
      }),
    },
    { method: 'PATCH', path: '/api/settings', handler: () => ({ ok: true }) },
  ]);
  renderWithProviders(<SettingsPage />);
  await userEvent.click(await screen.findByLabelText(/Log every request/));
  await userEvent.click(screen.getByLabelText(/Log who opens pages/));
  const days = screen.getByLabelText(/Keep requests for/);
  await userEvent.clear(days);
  await userEvent.type(days, '999');
  await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
  expect(await screen.findByText('Whole days from 1 to 365.')).toBeInTheDocument();
  expect(m.find('PATCH', '/api/settings')).toHaveLength(0);
  await userEvent.clear(days);
  await userEvent.type(days, '90');
  await userEvent.click(screen.getByRole('button', { name: /Review & save/ }));
  const d = within(await screen.findByRole('dialog'));
  expect(d.getByText('Log requests to apps: on')).toBeInTheDocument();
  await userEvent.click(d.getByRole('button', { name: /Apply/ }));
  await waitFor(() =>
    expect(m.find('PATCH', '/api/settings')[0]!.body).toEqual({
      requestLog: true,
      requestLogDays: 90,
      readAudit: true,
    }),
  );
}, 20000);

it('an agent: what happens when it does something unusual can be chosen; a refusal leaves it as it was', async () => {
  let refuse = false;
  let now = 'alert';
  const agent = () => ({
    id: 'agt_1',
    name: 'Bot',
    description: '',
    kind: 'ai_agent',
    status: 'active',
    unusual: now,
    token_ttl_seconds: 900,
    created_at: '2026-01-01T00:00:00Z',
    credentials: [],
    delegations: [],
    policies: [],
    activity: [],
  });
  const m = mockFetch([
    who(),
    { path: '/api/agents/agt_1', handler: agent },
    { path: '/api/apps', handler: () => ({ items: [] }) },
    { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
    {
      method: 'PATCH',
      path: '/api/agents/agt_1',
      handler: ({ body }) => {
        if (refuse) return json(403, { error: { code: 'FORBIDDEN', message: 'Not in an emergency session.' } });
        now = (body as { unusual: string }).unusual;
        return { ok: true };
      },
    },
  ]);
  renderWithProviders(
    <Routes>
      <Path path="/admin/agents/:id" element={<AgentDetailPage />} />
    </Routes>,
    { route: '/admin/agents/agt_1' },
  );
  const s = await screen.findByLabelText(/something unusual/);
  expect(s).toHaveValue('alert');
  await userEvent.selectOptions(s, 'suspend');
  await waitFor(() => expect(screen.getByLabelText(/something unusual/)).toHaveValue('suspend'));
  expect(m.find('PATCH', '/api/agents/agt_1')[0]!.body).toEqual({ unusual: 'suspend' });
  refuse = true;
  await userEvent.selectOptions(screen.getByLabelText(/something unusual/), 'off');
  expect(m.find('PATCH', '/api/agents/agt_1'), 'asks first').toHaveLength(1);
  await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Stop noticing' }));
  expect(await screen.findByText('Not in an emergency session.')).toBeInTheDocument();
  expect(screen.getByLabelText(/something unusual/)).toHaveValue('suspend');
});
