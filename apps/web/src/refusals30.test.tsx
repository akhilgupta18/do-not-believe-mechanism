import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ReactElement } from 'react';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { ChatAlertsCard } from './components/ChatAlertsCard';
import { DomainsCard } from './components/DomainsCard';
import { EmergencyModeCard } from './components/EmergencyModeCard';
import { SignInCard } from './components/SignInCard';
import AccessReviewPage from './pages/admin/AccessReview';
import AppWizardPage from './pages/admin/AppWizard';
import ApprovalsPage from './pages/admin/Approvals';
import GuestsPage from './pages/admin/Guests';
import RecordingPage from './pages/admin/Recording';
import SecurityScorePage from './pages/admin/SecurityScore';
import UsersPage from './pages/admin/Users';
import { json, mockFetch, renderWithProviders, session, type Route as Mock } from './test/utils';

/** The server says no: the page says why, claims no success, and the person can try again. */
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    open() {}
    dispose() {}
    write(_s: string, then?: () => void) {
      then?.();
    }
    resize() {}
  },
}));
vi.mock('@xterm/xterm/css/xterm.css', () => ({}));
afterEach(() => vi.unstubAllGlobals());

const WHY = 'Refused for this test.';
const later = new Date(Date.now() + 864e5).toISOString();
const now = new Date().toISOString();
const no = (method: string, path: string, status = 409, code = 'CONFLICT'): Mock => ({
  method,
  path,
  handler: () => json(status, { error: { code, message: WHY } }),
});
const get = (path: string, body: unknown): Mock => ({ path, handler: () => body });
const show = (ui: ReactElement, mocks: Mock[], route?: string) => {
  const m = mockFetch([get('/api/auth/session', session()), ...mocks]);
  renderWithProviders(ui, route ? { route } : {});
  return m;
};
const click = async (name: string | RegExp) => userEvent.click(await screen.findByRole('button', { name }));
const dialog = async () => within(await screen.findByRole('dialog'));
const said = async () => expect((await screen.findAllByText(new RegExp(WHY))).length).toBeGreaterThan(0);

describe('refused by the server', () => {
  it('an email domain that another organization has', async () => {
    show(<DomainsCard />, [no('POST', '/api/settings/domains'), get('/api/settings/domains', { items: [] })]);
    const field = await screen.findByPlaceholderText('acme.example');
    await userEvent.type(field, 'taken.example');
    await click(/add/i);
    await said();
    expect(field).toHaveValue('taken.example');
    expect(screen.getByText('No domains yet')).toBeInTheDocument();
  });

  it('emergency mode for an app', async () => {
    const off = { eligible: true, active: false, until: null, reason: null, startedAt: null, startedBy: null };
    show(<EmergencyModeCard appId="a1" appName="GitLab" />, [
      no('POST', '/api/apps/a1/emergency', 403, 'FORBIDDEN'),
      get('/api/apps/a1/emergency', off),
    ]);
    await click('Turn on emergency mode');
    await userEvent.type(screen.getByLabelText(/What is down/), 'EDR vendor outage');
    await click('Turn on');
    await said();
    expect(screen.queryByText('Emergency mode is on')).toBeNull();
  });

  it('a chat channel', async () => {
    const API = '/api/settings/alert-channels';
    show(<ChatAlertsCard />, [no('POST', API, 400, 'VALIDATION_FAILED'), get(API, { items: [] })]);
    await click('Add channel');
    await userEvent.type(screen.getByLabelText(/^Name/), 'IT team');
    await userEvent.type(screen.getByLabelText(/^Webhook URL/), 'https://hooks.slack.com/services/x');
    await userEvent.click(screen.getAllByRole('button', { name: 'Add channel' }).at(-1)!);
    await said();
    expect(screen.getByLabelText(/^Name/)).toHaveValue('IT team');
  });

  it('inviting a guest: no link is shown', async () => {
    show(<GuestsPage />, [
      get('/api/apps', {
        items: [{ id: 'app_w', name: 'Wiki', app_type: 'web', sensitivity: 'low', status: 'published' }],
      }),
      get('/api/users', { items: [], total: 0 }),
      no('POST', '/api/guests'),
      get('/api/guests', { items: [] }),
    ]);
    await userEvent.click((await screen.findAllByRole('button', { name: 'Invite a guest' }))[0]!);
    const d = await dialog();
    await userEvent.type(d.getByLabelText(/^Name/), 'New Guest');
    await userEvent.type(d.getByLabelText(/^Company/), 'Partner');
    await userEvent.type(d.getByLabelText(/^Email/), 'new@partner.test');
    await userEvent.click(await d.findByLabelText(/Wiki/));
    await userEvent.click(d.getByRole('button', { name: 'Invite' }));
    await said();
    expect(document.body.textContent).not.toContain('#token=');
    expect(d.getByLabelText(/^Email/)).toHaveValue('new@partner.test');
  });

  it('inviting a user: no invitation is shown', async () => {
    show(<UsersPage />, [
      get('/api/groups', { items: [] }),
      no('POST', '/api/users/invite'),
      get('/api/users', { items: [], total: 0 }),
    ]);
    await userEvent.click((await screen.findAllByRole('button', { name: 'Invite user' }))[0]!);
    await userEvent.type(await screen.findByPlaceholderText('jane@example.com'), 'jane@example.com');
    await userEvent.type(screen.getByPlaceholderText('Jane Doe'), 'Jane Doe');
    await click('Create invitation');
    await said();
    expect(screen.queryByText('Invitation ready')).toBeNull();
  });

  it('an answer in an access review: the question stays open', async () => {
    const m = show(
      <Routes>
        <Route path="/admin/access-reviews/:id" element={<AccessReviewPage />} />
      </Routes>,
      [
        no('POST', '/api/access-reviews/r1/decisions'),
        get('/api/access-reviews/r1', {
          id: 'r1',
          name: 'Q1',
          status: 'open',
          unanswered: 'remove',
          created_at: now,
          due_at: later,
          closed_at: null,
          created_by: 'ada@corp.test',
          total: 1,
          open: 1,
          keep: 0,
          remove: 0,
          mine: 1,
          truncated: false,
          items: [
            {
              id: 'i1',
              application_id: 'app_w',
              app_name: 'Wiki',
              user_id: 'u1',
              user_email: 'p1@corp.test',
              user_name: 'Person 1',
              via: ['Everyone'],
              last_used_at: now,
              reviewer: 'carol@corp.test',
              decision: null,
              decided_by: null,
              note: null,
              outcome: null,
              canDecide: true,
            },
          ],
        }),
      ],
      '/admin/access-reviews/r1',
    );
    await click('Person 1 still needs Wiki');
    await said();
    expect(m.find('POST', '/api/access-reviews/r1/decisions')).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Person 1 still needs Wiki' })).toBeEnabled();
  });

  it('approving a change that no longer fits', async () => {
    show(<ApprovalsPage />, [
      no('POST', '/api/approvals/p1/approve'),
      get('/api/approvals', {
        truncated: false,
        items: [
          {
            id: 'p1',
            status: 'pending',
            summary: 'Delete the policy "Block Erin"',
            changes: [],
            superOnly: false,
            requestedBy: 'ada@corp.test',
            sourceIp: '10.0.0.1',
            createdAt: now,
            expiresAt: later,
            decidedBy: null,
            decidedAt: null,
            note: null,
            mine: false,
            canDecide: true,
          },
        ],
      }),
    ]);
    await click('Approve');
    await userEvent.click((await dialog()).getByRole('button', { name: 'Approve' }));
    await said();
    expect(screen.queryByText('Approved: the change was made')).toBeNull();
  });

  it('applying a policy pack: it is not shown as in place', async () => {
    show(<SecurityScorePage />, [
      get('/api/security/score', { score: 62, grade: 'C', computedAt: now, checks: [] }),
      get('/api/security/packs', {
        items: [
          {
            id: 'base',
            name: 'Baseline',
            description: 'x',
            recommendedFor: 'all',
            applied: false,
            changes: [{ setting: 'Low apps: sign-in', from: 'none', to: 'a second factor' }],
            warnings: [],
          },
        ],
      }),
      get('/api/security/reports', {
        schedule: { enabled: true, weekday: 1, hourUtc: 7 },
        emailConfigured: true,
        total: 0,
        items: [],
      }),
      no('POST', '/api/security/packs/base/apply'),
    ]);
    await click('Review and apply');
    await userEvent.click((await dialog()).getByRole('button', { name: 'Apply' }));
    await said();
    expect(screen.queryByText('In place')).toBeNull();
  });

  it('letting a waiting session start, and ending it', async () => {
    const m = show(
      <Routes>
        <Route path="/admin/recordings/:id" element={<RecordingPage />} />
      </Routes>,
      [
        no('POST', '/api/recordings/r1/watch'),
        no('POST', '/api/recordings/r1/stop', 403, 'FORBIDDEN'),
        get('/api/recordings/r1', {
          recording: {
            id: 'r1',
            app_id: 'a1',
            app_name: 'Build server',
            actor_type: 'user',
            actor_id: 'u',
            actor_label: 'alice@example.test',
            kind: 'ssh',
            login: 'deploy',
            started_at: now,
            ended_at: null,
            end_reason: null,
            events: 0,
            bytes: '0',
            incomplete: false,
            waiting: true,
            watched_by: null,
          },
          next: null,
          upTo: 0,
          events: [],
        }),
      ],
      '/admin/recordings/r1',
    );
    await click('Let it start, and watch');
    await said();
    expect(screen.queryByText(/watches this session/)).toBeNull();
    const before = screen.getAllByText(new RegExp(WHY)).length;
    await click('End session');
    await screen.findByLabelText('Reason (optional)');
    await userEvent.click(screen.getAllByRole('button', { name: 'End session' }).at(-1)!);
    await waitFor(() => expect(m.find('POST', '/api/recordings/r1/stop')).toHaveLength(1));
    await waitFor(() => expect(screen.getAllByText(new RegExp(WHY)).length).toBeGreaterThan(before));
  });

  it('how DNB signs in to an app: the form stays with what was typed', async () => {
    show(<SignInCard app={{ id: 'a1', name: 'Bastion', app_type: 'ssh' } as never} editable />, [
      no('PUT', '/api/apps/a1/sign-in', 400, 'VALIDATION_FAILED'),
      get('/api/apps/a1/sign-in', { kind: 'ssh', configured: false }),
    ]);
    await click('Set up');
    await userEvent.type(screen.getByLabelText(/People may sign in as/), 'deploy');
    await userEvent.type(screen.getByLabelText(/Host key/), 'SHA256:abc');
    await click('Save');
    await said();
    expect(screen.getByLabelText(/People may sign in as/)).toHaveValue('deploy');
  });

  it('a new app: the wizard stays on its step, and nothing is published', async () => {
    const m = show(<AppWizardPage />, [
      get('/api/users', { items: [], total: 0 }),
      get('/api/groups', { items: [] }),
      get('/api/connector-groups', {
        items: [
          {
            id: 'cg_hq',
            name: 'HQ Datacenter',
            description: '',
            location: '',
            created_at: now,
            enroll_token_expires_at: null,
            connectors: [],
            app_count: 0,
            health: 'no_connectors',
          },
        ],
      }),
      no('POST', '/api/apps'),
    ]);
    const next = () => click(/Continue/);
    await userEvent.click(await screen.findByRole('radio', { name: /Web app/ }));
    await userEvent.type(screen.getByLabelText(/Application name/), 'Team Wiki');
    await next();
    await userEvent.type(await screen.findByLabelText(/Internal hostname/), 'wiki.corp.internal');
    await next();
    await screen.findByRole('heading', { name: 'Owner' });
    await next();
    await userEvent.click((await screen.findAllByRole('radio'))[0]!);
    await next();
    await userEvent.click(await screen.findByRole('radio', { name: /HQ Datacenter/ }));
    await next();
    await userEvent.click(await screen.findByLabelText(/Skip, I'll do it later/));
    await next();
    await screen.findByRole('heading', { name: 'Test connectivity' });
    await click('Skip test');
    await screen.findByRole('heading', { name: 'Review & publish' });
    await click('Publish');
    await said();
    expect(m.calls.some((c) => c.path.endsWith('/publish'))).toBe(false);
    expect(screen.queryByText(/is published/)).toBeNull();
    expect(screen.getByRole('button', { name: 'Publish' })).toBeEnabled();
  }, 20_000);
});
