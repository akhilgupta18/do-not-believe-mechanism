/** What the console says has to be so: before a click, after a failure, and when the server can't be reached. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { ReauthDialog } from './components/ReauthDialog';
import { SecondFactor, StaleNote } from './components/common';
import { AUDIT_ACTION_PREFIXES } from './lib/labels';
import { useApiQuery } from './lib/hooks';
import AccessRequestsPage from './pages/admin/AccessRequests';
import AccessReviewPage from './pages/admin/AccessReview';
import AppWizardPage from './pages/admin/AppWizard';
import GroupsPage from './pages/admin/Groups';
import GuestsPage from './pages/admin/Guests';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
const S = { path: '/api/auth/session', handler: () => session() };
const cg = {
  path: '/api/connector-groups',
  handler: () => ({
    items: [
      {
        id: 'cg',
        name: 'HQ',
        description: '',
        location: '',
        created_at: '',
        connectors: [],
        app_count: 0,
        health: 'healthy',
      },
    ],
  }),
};
const users = {
  path: '/api/users',
  handler: () => ({
    items: [
      { id: 'usr_admin', email: 'a@b.c', display_name: 'Ada Admin', status: 'active' },
      { id: 'usr_g', email: 'g@partner.test', display_name: 'Gina Guest', status: 'active', guest: true },
    ],
    total: 2,
  }),
};
const groups = { path: '/api/groups', handler: () => ({ items: [{ id: 'g1', name: 'Eng', member_count: 1 }] }) };
const noApps = { path: '/api/apps', handler: () => ({ items: [] }) };

describe('the app wizard', () => {
  const walk = async (type: RegExp) => {
    const u = userEvent.setup();
    const go = () => u.click(screen.getByRole('button', { name: /Continue|Skip test/ }));
    await screen.findByRole('heading', { name: 'Choose type' });
    await u.click(screen.getByRole('radio', { name: type }));
    await u.type(screen.getByLabelText(/Application name/), 'Bastion');
    await go();
    await u.type(screen.getByLabelText(/Internal hostname/), 'b.corp');
    await go();
    expect(screen.queryByRole('option', { name: /Gina Guest/ }), "a guest can't own an app").toBeNull();
    await go();
    await u.click(screen.getByRole('radio', { name: /medium/ }));
    await go();
    await u.click(await screen.findByRole('radio', { name: /HQ/ }));
    await go();
    return { u, go };
  };
  it.each([
    [/SSH/, false],
    [/Web app/, true],
  ])(
    'read-only access is offered only where it can be kept: %s',
    async (type, offered) => {
      mockFetch([S, cg, users, groups, noApps]);
      renderWithProviders(<AppWizardPage />);
      await walk(type);
      expect(screen.queryByRole('radio', { name: /Read-only access/ }) !== null).toBe(offered);
    },
    20_000,
  );
  it('the sign-in is too old for the rule at the end: says that the draft is there, and goes on after a confirmation', async () => {
    let old = true;
    const m = mockFetch([
      S,
      cg,
      users,
      groups,
      noApps,
      { method: 'POST', path: '/api/apps', handler: () => json(201, { id: 'app1', signingSecret: 's' }) },
      { method: 'POST', path: '/api/apps/app1/publish', handler: () => ({ ok: true }) },
      {
        method: 'POST',
        path: '/api/policies',
        handler: () =>
          old ? json(403, { error: { code: 'REAUTH_REQUIRED', message: 'sign in again' } }) : json(201, { id: 'pol1' }),
      },
    ]);
    renderWithProviders(
      <>
        <ReauthDialog />
        <Routes>
          <Route path="/" element={<AppWizardPage />} />
          <Route path="/admin/apps/app1" element={<p>THE APP</p>} />
        </Routes>
      </>,
    );
    const { u, go } = await walk(/SSH/);
    await u.click(await screen.findByRole('checkbox', { name: /Eng/ }));
    await go();
    await go();
    await u.click(screen.getByRole('button', { name: 'Publish' }));
    expect(await screen.findByText('Bastion is saved as a draft')).toBeInTheDocument();
    old = false;
    await u.click(within(screen.getByRole('dialog')).getAllByRole('button', { name: /Close/ })[0]!);
    await u.click(screen.getByRole('button', { name: 'Publish' }));
    await screen.findByText('THE APP');
    expect(m.find('POST', '/api/apps'), 'made once').toHaveLength(1);
  }, 30_000);
  it("an old sign-in is asked about before the eight steps, a fresh one isn't", async () => {
    const at = (min: number) => ({
      path: '/api/auth/session',
      handler: () => session({ user: user({ sessionStartedAt: new Date(Date.now() - min * 60_000).toISOString() }) }),
    });
    mockFetch([at(29), cg, users, groups, noApps]);
    const a = renderWithProviders(<AppWizardPage />);
    expect(await screen.findByText("Confirm it's you before you start")).toBeInTheDocument();
    a.unmount();
    mockFetch([at(1), cg, users, groups, noApps]);
    renderWithProviders(<AppWizardPage />);
    await screen.findByRole('heading', { name: 'Choose type' });
    expect(screen.queryByText("Confirm it's you before you start")).toBeNull();
  });
});
describe('lists', () => {
  it("a list that could not be loaded doesn't say that there is nothing", async () => {
    mockFetch([
      S,
      { path: '/api/groups', handler: () => json(500, { error: { code: 'INTERNAL', message: 'Broken' } }) },
    ]);
    renderWithProviders(<GroupsPage />);
    expect(await screen.findByText(/Broken/)).toBeInTheDocument();
    expect(screen.queryByText('No groups yet')).toBeNull();
  });
  it("one that refreshes by itself says since when it couldn't, and stops saying so", async () => {
    let up = true;
    mockFetch([
      { path: '/x', handler: () => (up ? { n: 1 } : json(503, { error: { code: 'INTERNAL', message: 'away' } })) },
    ]);
    const { result } = renderHook(() => useApiQuery<{ n: number }>('/x'));
    await waitFor(() => expect(result.current.data).toEqual({ n: 1 }));
    expect(result.current.staleSince).toBeNull();
    up = false;
    await act(() => result.current.reload());
    expect(result.current.data).toEqual({ n: 1 });
    expect(result.current.staleSince).toBeGreaterThan(Date.now() - 60_000);
    up = true;
    await act(() => result.current.reload());
    expect(result.current.staleSince).toBeNull();
    renderWithProviders(<StaleNote since={Date.now()} />);
    expect(screen.getByText(/Not updated since/)).toBeInTheDocument();
  });
  it('a request somebody else decided meanwhile leaves the list of waiting ones', async () => {
    let gone = false;
    const req = {
      id: 'areq_1',
      status: 'pending',
      reason: 'Incident',
      minutes: 60,
      readOnly: false,
      createdAt: new Date().toISOString(),
      mine: false,
      user: { id: 'b', email: 'b@x', displayName: 'Bob' },
      application: { id: 'a', name: 'Grafana' },
      decidedBy: null,
      decidedAt: null,
      note: null,
      startsAt: null,
      expiresAt: null,
    };
    mockFetch([
      S,
      { path: '/api/access-requests', handler: () => ({ items: gone ? [] : [req] }) },
      {
        method: 'POST',
        path: '/api/access-requests/areq_1/approve',
        handler: () => {
          gone = true;
          return json(409, { error: { code: 'CONFLICT', message: 'This request was already denied.' } });
        },
      },
    ]);
    renderWithProviders(<AccessRequestsPage />);
    await userEvent.click(await screen.findByRole('button', { name: 'Approve' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Approve' }));
    expect(await screen.findByText('No requests waiting')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});
it('a review that is over: no invitation to change answers, and what the deadline took is counted', async () => {
  mockFetch([
    S,
    {
      path: /\/api\/access-reviews\/r1/,
      handler: () => ({
        id: 'r1',
        name: 'Q1',
        status: 'closed',
        unanswered: 'remove',
        due_at: '2026-12-01T00:00:00Z',
        closed_at: '2026-12-01T00:00:00Z',
        total: 3,
        open: 0,
        keep: 1,
        remove: 0,
        removed_unanswered: 2,
        mine: 0,
        truncated: false,
        items: [],
      }),
    },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/access-reviews/:id" element={<AccessReviewPage />} />
    </Routes>,
    { route: '/admin/access-reviews/r1' },
  );
  expect(await screen.findByText(/2 removed because nobody answered/)).toBeInTheDocument();
  expect(screen.getByText('This review has ended')).toBeInTheDocument();
  expect(screen.queryByText(/still change answers/)).toBeNull();
});
it("a guest who becomes restricted: the apps that don't fit are named, and can be taken out", async () => {
  const app = (id: string, name: string, app_type: string) => ({
    id,
    name,
    app_type,
    sensitivity: 'low',
    status: 'published',
  });
  const m = mockFetch([
    S,
    users,
    { path: '/api/apps', handler: () => ({ items: [app('w', 'Wiki', 'web'), app('s', 'Shell', 'ssh')] }) },
    { method: 'PATCH', path: '/api/guests/usr_g', handler: () => ({ ok: true }) },
    {
      path: '/api/guests',
      handler: () => ({
        items: [
          {
            id: 'usr_g',
            email: 'g@partner.test',
            display_name: 'Gina',
            status: 'active',
            company: 'P',
            sponsor_id: 'usr_admin',
            sponsor: 'a@b.c',
            confirmed_at: '2026-12-01T00:00:00Z',
            expires_at: '2027-02-01T00:00:00Z',
            restricted: false,
            last_login_at: null,
            created_at: '2026-12-01T00:00:00Z',
            invited: false,
            applications: [
              { id: 'w', name: 'Wiki' },
              { id: 's', name: 'Shell' },
            ],
          },
        ],
      }),
    },
  ]);
  renderWithProviders(<GuestsPage />);
  await userEvent.click(await screen.findByRole('button', { name: /Change/ }));
  const d = await screen.findByRole('dialog');
  await userEvent.click(within(d).getByRole('switch', { name: /Restricted/ }));
  expect(within(d).getByText(/Shell: only web apps/)).toBeInTheDocument();
  await userEvent.click(within(d).getByRole('button', { name: 'Take them out' }));
  await userEvent.click(within(d).getByRole('button', { name: 'Save' }));
  await waitFor(() =>
    expect(m.find('PATCH', '/api/guests/usr_g')[0]?.body).toEqual({ restricted: true, applications: ['w'] }),
  );
});
it('a second factor is named for what it is', () => {
  for (const [p, text] of [
    [{ app: false, passkeys: 1, idp: false }, 'Passkey'],
    [{ app: true, passkeys: 2, idp: true }, 'Passkey, Authenticator app'],
    [{ app: false, passkeys: 0, idp: true }, 'At the identity provider'],
    [{ app: false, passkeys: 0, idp: false }, 'None'],
  ] as const) {
    const r = renderWithProviders(<SecondFactor {...p} />);
    expect(screen.getByText(text)).toBeInTheDocument();
    r.unmount();
  }
});
it('every kind of event in the audit log can be chosen in the filter', () => {
  const files = import.meta.glob('../../api/src/**/*.ts', { query: '?raw', import: 'default', eager: true }) as Record<
    string,
    string
  >;
  const actions = new Set(
    Object.values(files).flatMap((s) => [...s.matchAll(/action: '([a-z_]+(?:\.[a-z_]+)+)'/g)].map((m) => m[1]!)),
  );
  expect(actions.size).toBeGreaterThan(100);
  const known = AUDIT_ACTION_PREFIXES.map((p) => p.value).filter(Boolean);
  expect([...actions].filter((a) => !known.some((p) => a.startsWith(p)))).toEqual([]);
});
