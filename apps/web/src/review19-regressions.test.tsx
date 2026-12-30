import { useState } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { App } from './App';
import { ErrorBoundary } from './components/ErrorBoundary';
import { ReauthDialog } from './components/ReauthDialog';
import { Modal } from './components/ui';
import { toMcpRules } from './components/McpRulesEditor';
import { http } from './lib/api';
import { cleanDraft, jsonProblem, validateDraft } from './lib/policyDraft';
import { PortalLayout } from './layouts/PortalLayout';
import AppWizardPage from './pages/admin/AppWizard';
import { hoursHere, localToUtc, nextRun } from './pages/admin/SecurityScore';
import { PortalHome } from './pages/portal/PortalHome';
import PolicyBuilderPage from './pages/admin/PolicyBuilder';
import { json, mockFetch, renderWithProviders, session } from './test/utils';

describe('a change that needs a recent sign-in', () => {
  const Where = () => {
    const l = useLocation();
    return <p data-testid="where">{l.pathname + l.search}</p>;
  };
  it('offers to sign in again, asks the provider afresh, and comes back to the same page', async () => {
    let out = false;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => (out ? session({ user: null, isAdmin: false }) : session()) },
      {
        method: 'POST',
        path: '/api/auth/logout',
        handler: () => {
          out = true;
          return { ok: true };
        },
      },
      {
        method: 'PUT',
        path: '/api/settings/email',
        handler: () =>
          json(403, {
            error: { code: 'REAUTH_REQUIRED', message: 'Sign in again with MFA before changing the mail server.' },
          }),
      },
    ]);
    renderWithProviders(
      <>
        <ReauthDialog />
        <Where />
      </>,
      { route: '/admin/settings?tab=email' },
    );
    await waitFor(() => expect(m.find('GET', '/api/auth/session').length).toBeGreaterThan(0));
    await http.put('/api/settings/email', {}).catch(() => undefined);
    expect(await screen.findByRole('dialog')).toHaveTextContent('before changing the mail server');
    fireEvent.click(screen.getByRole('button', { name: 'Sign in again' }));
    await waitFor(() =>
      expect(screen.getByTestId('where')).toHaveTextContent(
        `/login?next=${encodeURIComponent('/admin/settings?tab=email')}&fresh=1`,
      ),
    );
  });
});

describe('signing out inside the real app (its route guard also sends people to the sign-in page)', () => {
  const Where = () => {
    const l = useLocation();
    return <p data-testid="where">{l.pathname + l.search}</p>;
  };
  const start = (route: string) => {
    let out = false;
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => (out ? session({ user: null, isAdmin: false }) : session()) },
      {
        method: 'POST',
        path: '/api/auth/logout',
        handler: () => {
          out = true;
          return { ok: true };
        },
      },
      {
        method: 'PUT',
        path: '/api/settings/email',
        handler: () => json(403, { error: { code: 'REAUTH_REQUIRED', message: 'Sign in again with MFA.' } }),
      },
    ]);
    renderWithProviders(
      <>
        <App />
        <Where />
      </>,
      { route },
    );
    return m;
  };
  const settled = async (want: string) => {
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent(want));
    await new Promise((r) => setTimeout(r, 150));
    expect(screen.getByTestId('where').textContent).toBe(want);
  };
  it('"Sign in again" keeps "ask the provider again": without it single sign-on people went round in circles', async () => {
    const m = start('/portal/device');
    await waitFor(() => expect(m.find('GET', '/api/auth/session').length).toBeGreaterThan(0));
    await screen.findByRole('button', { name: /Ada|account|menu/i });
    await http.put('/api/settings/email', {}).catch(() => undefined);
    fireEvent.click(await screen.findByRole('button', { name: 'Sign in again' }));
    await settled(`/login?next=${encodeURIComponent('/portal/device')}&fresh=1`);
  });
  it('"Sign out" does not leave the next person on the page of the last one', async () => {
    start('/portal/device');
    await userEvent.click(await screen.findByRole('button', { name: /Ada|account|menu/i }));
    await userEvent.click(await screen.findByRole('button', { name: 'Sign out' }));
    await settled('/login');
  });
});

describe('dialogs', () => {
  function Two() {
    const [a, setA] = useState(false);
    const [b, setB] = useState(false);
    return (
      <>
        <button onClick={() => setA(true)}>open</button>
        <Modal open={a} onClose={() => setA(false)} title="First">
          <button
            onClick={() => {
              setB(true);
              setTimeout(() => setA(false));
            }}
          >
            go on
          </button>
        </Modal>
        <Modal
          open={b}
          shownOnce
          onClose={() => setB(false)}
          title="Secret"
          footer={<button onClick={() => setB(false)}>Stored</button>}
        >
          s3cret
        </Modal>
      </>
    );
  }
  it('one opened from another keeps the focus; afterwards the page scrolls and the focus is back at the start', async () => {
    render(<Two />);
    const open = screen.getByText('open');
    open.focus();
    fireEvent.click(open);
    const go = screen.getByText('go on');
    go.focus();
    fireEvent.click(go);
    await waitFor(() => expect(screen.queryByText('First')).toBeNull());
    expect(screen.getByRole('dialog').contains(document.activeElement)).toBe(true);
    // A secret shown once survives Escape and a click outside.
    fireEvent.keyDown(document, { key: 'Escape' });
    fireEvent.click(document.querySelector('.backdrop-blur-\\[2px\\]')!);
    expect(screen.getByText('s3cret')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Stored'));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.body.style.overflow).toBe('');
    expect(document.activeElement).toBe(open);
  });
});

it('a page that cannot be drawn shows a way out, and the next page works', () => {
  const quiet = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  const Bad = () => {
    throw new Error('chunk is gone');
  };
  const { rerender } = render(
    <MemoryRouter>
      <ErrorBoundary where="/a">
        <Routes>
          <Route path="*" element={<Bad />} />
        </Routes>
      </ErrorBoundary>
    </MemoryRouter>,
  );
  expect(screen.getByRole('alert')).toHaveTextContent('This page could not be shown');
  rerender(
    <MemoryRouter>
      <ErrorBoundary where="/b">
        <p>fine</p>
      </ErrorBoundary>
    </MemoryRouter>,
  );
  expect(screen.getByText('fine')).toBeInTheDocument();
  quiet.mockRestore();
});

describe('policy editor', () => {
  const policy = {
    id: 'pol_1',
    name: 'Staff',
    description: '',
    enabled: true,
    mode: 'monitor',
    effect: 'allow',
    priority: 100,
    subjects: { groups: ['grp_gone'] },
    targets: { applications: ['app_1'] },
    conditions: { minAuthStrength: 'mfa' },
    obligations: {},
    status: 'active',
    version: 3,
    summary: 'x',
  };
  const open = async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      { path: '/api/policies/pol_1', handler: () => policy },
      { path: '/api/groups', handler: () => ({ items: [{ id: 'grp_a', name: 'Engineering', member_count: 1 }] }) },
      {
        path: '/api/apps',
        handler: () => ({ items: [{ id: 'app_1', name: 'Wiki', sensitivity: 'low', status: 'published' }] }),
      },
      { path: '/api/policies/templates', handler: () => ({ items: [] }) },
      { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
      { method: 'PATCH', path: '/api/policies/pol_1', handler: () => ({ version: 4 }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/p/:id" element={<PolicyBuilderPage />} />
      </Routes>,
      { route: '/p/pol_1' },
    );
    await screen.findByDisplayValue('Staff');
    return m;
  };
  const save = () => fireEvent.click(screen.getByRole('button', { name: /Save changes/ }));
  it('JSON that is broken or misspelt is not saved, and says why', async () => {
    const m = await open();
    fireEvent.click(screen.getByRole('tab', { name: /Advanced/ }));
    const box = await screen.findByLabelText(/JSON/i, { selector: 'textarea' });
    for (const [text, why] of [
      ['{ "name": ', /JSON|Unexpected|Expected/],
      [JSON.stringify({ ...policy, conditions: { minAuthStrenght: 'mfa' } }), /minAuthStrenght/],
      [JSON.stringify({ ...policy, conditions: { allowedCountries: [] } }), /allowedCountries/],
    ] as const) {
      fireEvent.change(box, { target: { value: text } });
      expect((await screen.findAllByText(why)).length).toBeGreaterThan(0);
      save();
    }
    expect(m.find('PATCH', '/api/policies/pol_1')).toHaveLength(0);
    fireEvent.change(box, { target: { value: JSON.stringify({ ...policy, name: 'Staff 2' }) } });
    save();
    await waitFor(() => expect(m.find('PATCH', '/api/policies/pol_1')).toHaveLength(1));
    expect(m.find('PATCH', '/api/policies/pol_1')[0]!.body).toMatchObject({ name: 'Staff 2', version: 3 });
  });
  it('a deleted group can be taken out, and an emptied priority is not 0', async () => {
    const m = await open();
    expect((await screen.findAllByText(/Deleted group/)).length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText('Priority'), { target: { value: '' } });
    save();
    expect(await screen.findByText('Enter a whole number from 0 to 10000.')).toBeInTheDocument();
    expect(m.find('PATCH', '/api/policies/pol_1')).toHaveLength(0);
  });
  it('a session age of 0 and lists of nothing are mistakes, what the API returns is not', () => {
    expect(validateDraft(cleanDraft({ ...policy, conditions: { maxSessionAgeMinutes: 0 } } as never))).toHaveProperty([
      'conditions.maxSessionAgeMinutes',
    ]);
    expect(jsonProblem(policy)).toBeNull();
    expect(jsonProblem({ ...policy, actionss: ['read'] })).toMatch(/actionss/);
    expect(jsonProblem({ ...policy, actions: [] })).toMatch(/actions/);
  });
});

it('MCP tool rules: values keep their spaces, and a rule that would get lost is an error', () => {
  const tool = (args: object[], name = 'read') =>
    toMcpRules({ tools: [{ name, readOnly: true, args: args as never }], resources: false, prompts: false });
  const a = (arg: string, kind: string, values: string) => ({ arg, kind, values, required: false });
  expect(tool([a('path', 'glob', '/srv/My Docs *')])).toMatchObject({
    rules: { tools: [{ args: { path: { glob: ['/srv/My Docs *'] } } }] },
  });
  expect(tool([a('path', 'prefix', '/srv/'), a('path', 'glob', '*.md')])).toMatchObject({
    rules: { tools: [{ args: { path: { prefix: ['/srv/'], glob: ['*.md'] } } }] },
  });
  expect(tool([a('path', 'prefix', '/a/'), a('path', 'prefix', '/b/')])).toHaveProperty('error');
  expect(tool([a('', 'prefix', '/a/')])).toHaveProperty('error');
  expect(
    toMcpRules({
      tools: [
        { name: 'x', readOnly: true, args: [] },
        { name: '', readOnly: true, args: [a('p', 'oneOf', '1')] as never },
      ],
      resources: false,
      prompts: false,
    }),
  ).toHaveProperty('error');
});

it('app wizard: plain HTTP can be chosen, and a second try replaces the first choice of group', async () => {
  const u = userEvent.setup();
  let publishes = 0;
  const m = mockFetch([
    { path: '/api/auth/session', handler: () => session() },
    { path: '/api/users', handler: () => ({ items: [], total: 0 }) },
    {
      path: '/api/connector-groups',
      handler: () => ({
        items: [{ id: 'cg', name: 'HQ', location: '', connectors: [], app_count: 0, health: 'healthy' }],
      }),
    },
    {
      path: '/api/groups',
      handler: () => ({
        items: [
          { id: 'grp_a', name: 'Engineering', member_count: 2 },
          { id: 'grp_b', name: 'Finance', member_count: 2 },
        ],
      }),
    },
    { method: 'POST', path: '/api/apps', handler: () => ({ id: 'app_9' }) },
    { method: 'POST', path: '/api/policies', handler: () => json(201, { id: `pol_${++publishes}` }) },
    { method: 'DELETE', path: '/api/policies/pol_1', handler: () => ({ ok: true }) },
    {
      method: 'POST',
      path: '/api/apps/app_9/publish',
      handler: () => (publishes === 1 ? json(500, { error: { code: 'INTERNAL', message: 'no' } }) : { ok: true }),
    },
  ]);
  renderWithProviders(<AppWizardPage />);
  const next = () => u.click(screen.getByRole('button', { name: /Continue|Skip test/ }));
  const back = () => u.click(screen.getByRole('button', { name: /Back/ }));
  await u.click(await screen.findByRole('radio', { name: /Web app/ }));
  await u.type(screen.getByLabelText(/Application name/), 'Menu');
  await next();
  await u.type(screen.getByLabelText(/Internal hostname/), 'menu.corp.test');
  await u.selectOptions(screen.getByLabelText(/^Connection/), 'http');
  expect(screen.getByLabelText(/^Port/)).toHaveValue('80');
  await next();
  await next();
  await u.click(screen.getByRole('radio', { name: /^Low/i }));
  await next();
  await u.click(await screen.findByRole('radio', { name: /HQ/ }));
  await next();
  await u.click(await screen.findByRole('checkbox', { name: /Engineering/ }));
  await next();
  await next();
  await u.click(screen.getByRole('button', { name: 'Publish' }));
  await waitFor(() => expect(m.find('POST', '/api/apps/app_9/publish')).toHaveLength(1));
  expect(m.find('POST', '/api/apps')[0]!.body).toMatchObject({ protocol: 'http', internalPort: 80 });
  await back();
  await back();
  await u.click(screen.getByRole('checkbox', { name: /Engineering/ }));
  await u.click(screen.getByRole('checkbox', { name: /Finance/ }));
  await next();
  await next();
  await u.click(screen.getByRole('button', { name: 'Publish' }));
  await waitFor(() => expect(m.find('POST', '/api/policies')).toHaveLength(2));
  expect(m.find('DELETE', '/api/policies/pol_1')).toHaveLength(1);
  expect(m.find('POST', '/api/policies')[1]!.body).toMatchObject({ subjects: { groups: ['grp_b'] } });
}, 20_000);

describe('small things that misled people', () => {
  it('the report hour in a half-hour time zone stays what was chosen', () => {
    const tz = process.env.TZ;
    process.env.TZ = 'Asia/Kolkata';
    try {
      const now = new Date('2026-12-17T12:00:00Z');
      const h = hoursHere(1, now).find((x) => x.label === '09:30')!;
      expect(h.value).toBe('4');
      for (const day of [1, 3, 0]) {
        const s = localToUtc(day, 4, now);
        const t = nextRun(s, now);
        expect([t.getDay(), t.getHours(), t.getMinutes()]).toEqual([day, 9, 30]);
      }
      const early = localToUtc(1, 20, now);
      expect(nextRun(early, now).getDay()).toBe(1);
      expect(early.weekday).toBe(0); // 01:30 on Monday is Sunday in UTC
    } finally {
      process.env.TZ = tz;
    }
  });
  it('a click is not repeated as someone else who signed in from another tab', async () => {
    let who = 'usr_admin';
    const m = mockFetch([
      { path: '/api/auth/session', handler: () => session({ user: { ...session().user!, id: who } }) },
      {
        method: 'POST',
        path: '/api/x',
        handler: () => json(403, { error: { code: 'CSRF_FAILED', message: 'expired' } }),
      },
    ]);
    renderWithProviders(<p>page</p>);
    await waitFor(() => expect(m.find('GET', '/api/auth/session')).toHaveLength(1));
    await new Promise((r) => setTimeout(r, 0));
    await http.post('/api/x').catch(() => undefined);
    expect(m.find('POST', '/api/x')).toHaveLength(2); // the same person: tried again
    who = 'usr_bob';
    await http.post('/api/x').catch(() => undefined);
    expect(m.find('POST', '/api/x')).toHaveLength(3);
  });
  it('the portal offers no app that only agents can use, and says when sessions could not be loaded', async () => {
    const app = (id: string, name: string, more = {}) => ({
      id,
      name,
      description: '',
      icon: '',
      appType: 'web',
      sensitivity: 'low',
      environment: 'production',
      alias: id,
      entitled: true,
      status: 'available',
      decision: { outcome: 'ALLOW', code: 'ALLOWED', reasons: [], remediation: [], obligations: {} },
      ...more,
    });
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/portal/me',
        handler: () => ({
          user: { id: 'u', email: 'a@corp.test', displayName: 'Ada', groups: [], authStrength: 'mfa' },
          device: null,
          requiredActions: [],
          demoCountry: null,
        }),
      },
      {
        path: '/api/portal/apps',
        handler: () => ({ items: [app('a', 'Wiki'), app('b', 'Orders MCP', { agentsOnly: true })] }),
      },
      {
        path: '/api/portal/sessions',
        handler: () => json(500, { error: { code: 'INTERNAL', message: 'Sessions are broken' } }),
      },
      { path: '/api/portal/requests', handler: () => ({ items: [] }) },
      { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route element={<PortalLayout />}>
          <Route path="/portal" element={<PortalHome />} />
        </Route>
      </Routes>,
      { route: '/portal' },
    );
    expect(await screen.findByText('Wiki')).toBeInTheDocument();
    expect(screen.queryByText('Orders MCP')).toBeNull();
    expect(await screen.findByText(/Sessions are broken/)).toBeInTheDocument();
    expect(screen.queryByText('No sessions yet')).toBeNull();
  });
});
