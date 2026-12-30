/** Parts of the console that had no test of their own: what they do when all is well, and what they say when it isn't. */
import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DEFAULT_DEEPER } from '@dnb/policy';
import { AgentEnrollCard } from './components/AgentEnrollCard';
import { AuditStreaming } from './components/AuditStreaming';
import { ConsoleState } from './components/ConsoleState';
import { CheckLine, DecisionDetails } from './components/DecisionDetails';
import { DeeperChecks, deeperChanges, deeperErrors, deeperToSave } from './components/DeeperChecks';
import { EmergencyAccessCard } from './components/EmergencyAccessCard';
import { EncryptionCard } from './components/EncryptionCard';
import { GuestLinkModal, guestState, type Guest } from './components/GuestParts';
import { Pager, usePaged } from './components/Pager';
import { PasskeyEachTimeCard } from './components/PasskeyEachTimeCard';
import { TrustedPlatforms } from './components/TrustedPlatforms';
import { UserMultiSelect, UserSelect, useUserPicker } from './components/UserPicker';
import type { AppDetail } from './lib/types';
import { AuthShell } from './pages/AuthShell';
import AppsPage from './pages/admin/Apps';
import DevicesPage from './pages/admin/Devices';
import GroupsPage from './pages/admin/Groups';
import IdentityProvidersPage from './pages/admin/IdentityProviders';
import { json, mockFetch, renderWithProviders, session, user, type Route } from './test/utils';

const who = (permissions = ['*'], roles = ['user', 'super_admin']): Route => ({
  path: '/api/auth/session',
  handler: () => session({ user: user({ permissions, roles }) }),
});
const auditor = who(
  ['apps:read', 'users:read', 'groups:read', 'devices:read', 'idp:read', 'settings:read', 'audit:read'],
  ['user', 'auditor'],
);
const down = () => json(500, { error: { code: 'INTERNAL', message: 'The server has a problem.' } });
const refused =
  (message: string, code = 'FORBIDDEN', status = 403) =>
  () =>
    json(status, { error: { code, message } });
const click = (name: string | RegExp) => userEvent.click(screen.getByRole('button', { name }));
const dialog = async () => within(await screen.findByRole('dialog'));
beforeEach(() => vi.unstubAllGlobals());

describe('lists: full, empty, filtered to nothing, not loaded, and without the right to change them', () => {
  const app = {
    id: 'app_1',
    name: 'Wiki',
    icon: '',
    app_type: 'web',
    sensitivity: 'low',
    status: 'published',
    health_status: 'healthy',
    healthy_connectors: 1,
    connector_group_id: 'cg',
    connector_group_name: 'HQ',
    owner_name: 'Carol',
    public_alias: 'wiki',
    internal_host: 'wiki.corp',
  };
  const LISTS: {
    name: string;
    ui: () => React.ReactElement;
    path: string;
    row: object;
    shows: string;
    more?: Route[];
    empty: string;
    add?: { button: string; link?: boolean };
    search: string;
    nothing: string;
  }[] = [
    {
      name: 'applications',
      ui: () => <AppsPage />,
      path: '/api/apps',
      row: app,
      shows: 'Wiki',
      empty: 'No applications yet',
      add: { button: 'Register application', link: true },
      search: 'Search applications',
      nothing: 'No applications match',
    },
    {
      name: 'groups',
      ui: () => <GroupsPage />,
      path: '/api/groups',
      row: {
        id: 'g',
        name: 'Engineering',
        description: '',
        member_count: 3,
        source: 'local',
        created_at: '2026-12-01T00:00:00Z',
      },
      shows: 'Engineering',
      empty: 'No groups yet',
      add: { button: 'Create group' },
      search: 'Search groups',
      nothing: 'No groups match',
    },
    {
      name: 'devices',
      ui: () => <DevicesPage />,
      path: '/api/devices',
      row: {
        id: 'd',
        name: 'Laptop 1',
        user_id: 'u',
        user_name: 'Alice',
        user_email: 'a@x.test',
        os_type: 'linux',
        os_version: '1',
        managed: false,
        posture_status: 'unhealthy',
        failed_checks: ['disk_encryption'],
        last_checkin_at: null,
      },
      shows: 'Laptop 1',
      more: [{ path: '/api/integrations', handler: () => ({ items: [] }) }],
      empty: 'No devices registered yet',
      search: 'Search devices',
      nothing: 'No devices match',
    },
    {
      name: 'identity providers',
      ui: () => <IdentityProvidersPage />,
      path: '/api/identity-providers',
      row: {
        id: 'i',
        name: 'Okta',
        kind: 'oidc',
        enabled: false,
        issuer_url: 'https://okta.test',
        last_test_at: null,
        last_test_result: { ok: false },
      },
      shows: 'Okta',
      more: [{ path: '/api/scim-tokens', handler: () => ({ items: [], baseUrl: 'https://x/scim' }) }],
      empty: 'No identity providers yet',
      add: { button: 'Add identity provider', link: true },
      search: '',
      nothing: '',
    },
  ];
  it.each(LISTS)('$name', async (l) => {
    let items: object[] = [l.row];
    let broken = false;
    const list: Route = {
      path: l.path,
      handler: ({ url }) => {
        if (broken) return down();
        const some = url.includes('q=') ? [] : items;
        return { items: some, total: some.length, summary: { unhealthy: some.length } };
      },
    };
    mockFetch([who(), list, ...(l.more ?? [])]);
    const a = renderWithProviders(l.ui());
    expect(await screen.findByText(l.shows)).toBeInTheDocument();
    if (l.add)
      expect(screen.getAllByRole(l.add.link ? 'link' : 'button', { name: l.add.button })[0]).toBeInTheDocument();
    if (l.search) {
      await userEvent.type(screen.getByLabelText(l.search), 'zzz');
      expect(await screen.findByText(l.nothing)).toBeInTheDocument();
    }
    a.unmount();
    items = [];
    const b = renderWithProviders(l.ui());
    expect(await screen.findByText(l.empty)).toBeInTheDocument();
    b.unmount();
    broken = true;
    const c = renderWithProviders(l.ui());
    expect(await screen.findByText(/The server has a problem/)).toBeInTheDocument();
    broken = false;
    items = [l.row];
    await userEvent.click(screen.getAllByRole('button', { name: /again|retry/i })[0]!);
    expect(await screen.findByText(l.shows)).toBeInTheDocument();
    c.unmount();
    mockFetch([auditor, list, ...(l.more ?? [])]);
    renderWithProviders(l.ui());
    expect(await screen.findByText(l.shows)).toBeInTheDocument();
    if (l.add) expect(screen.queryAllByRole(l.add.link ? 'link' : 'button', { name: l.add.button })).toHaveLength(0);
  });
  it('applications by health', async () => {
    const at = (name: string, health_status: string, healthy_connectors: number) => ({
      ...app,
      id: name,
      name,
      health_status,
      healthy_connectors,
    });
    mockFetch([
      who(),
      {
        path: '/api/apps',
        handler: () => ({
          items: [
            at('Up', 'healthy', 1),
            at('Down', 'unreachable', 1),
            at('Cut off', 'healthy', 0),
            at('New', 'unknown', 1),
          ],
        }),
      },
    ]);
    renderWithProviders(<AppsPage />);
    await screen.findByText('Up');
    for (const [value, name] of [
      ['healthy', 'Up'],
      ['unreachable', 'Down'],
      ['no_connector', 'Cut off'],
      ['untested', 'New'],
    ]) {
      await userEvent.selectOptions(screen.getByLabelText('Health'), value!);
      expect(['Up', 'Down', 'Cut off', 'New'].filter((n) => screen.queryByText(n))).toEqual([name]);
    }
  });
  it('a group: without a name, with one that is taken, and made', async () => {
    let taken = true;
    const m = mockFetch([
      who(),
      { path: '/api/groups', handler: () => ({ items: [] }) },
      {
        method: 'POST',
        path: '/api/groups',
        handler: () =>
          taken
            ? json(409, { error: { code: 'CONFLICT', message: 'A group with this name already exists.' } })
            : { id: 'g' },
      },
    ]);
    renderWithProviders(<GroupsPage />);
    await screen.findByText('No groups yet');
    await userEvent.click(screen.getAllByRole('button', { name: 'Create group' })[0]!);
    const d = await dialog();
    await userEvent.click(d.getByRole('button', { name: 'Create group' }));
    expect(await d.findByText('Enter a group name.')).toBeInTheDocument();
    expect(m.find('POST', '/api/groups')).toHaveLength(0);
    await userEvent.type(d.getByLabelText(/^Name/), ' Pilot ');
    await userEvent.click(d.getByRole('button', { name: 'Create group' }));
    expect((await d.findAllByText(/already exists/)).length).toBeGreaterThan(0);
    taken = false;
    await userEvent.click(d.getByRole('button', { name: 'Create group' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(m.find('POST', '/api/groups')[1]!.body).toEqual({ name: 'Pilot', description: '' });
  });
});

describe('lists in pages', () => {
  const Paged = ({ n }: { n: number }) => {
    const { shown, pager } = usePaged(
      Array.from({ length: n }, (_, i) => `row ${i + 1}`),
      '',
    );
    return (
      <>
        <p>
          {shown[0]} … {shown.at(-1)}
        </p>
        {pager}
      </>
    );
  };
  it('nothing for one page; first, next, last, and back when the last one of a page is gone', async () => {
    const { rerender, container } = render(<Paged n={50} />);
    expect(container.querySelector('nav')).toBeNull();
    rerender(<Paged n={101} />);
    expect(screen.getByRole('button', { name: 'Previous' })).toBeDisabled();
    await click('Next');
    await click('Next');
    expect(screen.getByText('101–101 of 101')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
    rerender(<Paged n={100} />);
    expect(screen.getByText('51–100 of 100')).toBeInTheDocument();
  });
  it('waits while the next page is on its way', () => {
    render(<Pager page={0} total={99} onPage={() => undefined} busy />);
    expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();
  });
});

describe("the device agent's link", () => {
  const link = 'c'.repeat(43);
  const routes = (over: Route[] = []): Route[] => [
    ...over,
    who(),
    {
      path: '/api/portal/devices/enroll-command',
      handler: () => ({ linux: 'sudo dnb-agent enroll', macos: 'sudo mac' }),
    },
  ];
  it('shows the command; with a link the code, then that the computer is registered', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let status = 'pending';
      const done = vi.fn();
      const m = mockFetch(
        routes([
          {
            method: 'POST',
            path: '/api/portal/devices/enrollments',
            handler: () => ({ id: 'e', code: 'Q4MZD-7KXWA' }),
          },
          { path: '/api/portal/devices/enrollments/e', handler: () => ({ status, device: { name: 'PC' } }) },
        ]),
      );
      const a = renderWithProviders(<AgentEnrollCard onEnrolled={done} />);
      expect(await screen.findByText('sudo dnb-agent enroll')).toBeInTheDocument();
      expect(m.find('POST', '/api/portal/devices/enrollments')).toHaveLength(0);
      a.unmount();
      renderWithProviders(<AgentEnrollCard onEnrolled={done} />, { route: `/portal/device?enroll=${link}` });
      expect(await screen.findByText('Q4MZD-7KXWA')).toBeInTheDocument();
      expect(m.find('POST', '/api/portal/devices/enrollments')[0]!.body).toEqual({ challenge: link });
      expect(done).not.toHaveBeenCalled();
      status = 'completed';
      await vi.advanceTimersByTimeAsync(3500);
      await waitFor(() => expect(done).toHaveBeenCalledOnce());
    } finally {
      vi.useRealTimers();
    }
  });
  it('a link that is none asks for nothing; a refusal and an old code are said', async () => {
    const m = mockFetch(routes());
    const a = renderWithProviders(<AgentEnrollCard onEnrolled={() => undefined} />, {
      route: '/portal/device?enroll=short',
    });
    expect(await screen.findByText(/That is not a device agent link/)).toBeInTheDocument();
    expect(m.find('POST', '/api/portal/devices/enrollments')).toHaveLength(0);
    a.unmount();
    mockFetch(
      routes([
        {
          method: 'POST',
          path: '/api/portal/devices/enrollments',
          handler: refused('You have reached the limit of 10 devices.', 'CONFLICT', 409),
        },
      ]),
    );
    const b = renderWithProviders(<AgentEnrollCard onEnrolled={() => undefined} />, {
      route: `/portal/device?enroll=${link}`,
    });
    expect(await screen.findByText(/limit of 10 devices/)).toBeInTheDocument();
    b.unmount();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      mockFetch(
        routes([
          {
            method: 'POST',
            path: '/api/portal/devices/enrollments',
            handler: () => ({ id: 'e', code: 'Q4MZD-7KXWA' }),
          },
          { path: '/api/portal/devices/enrollments/e', handler: () => ({ status: 'expired' }) },
        ]),
      );
      renderWithProviders(<AgentEnrollCard onEnrolled={() => undefined} />, { route: `/portal/device?enroll=${link}` });
      await screen.findByText('Q4MZD-7KXWA');
      await vi.advanceTimersByTimeAsync(3500);
      expect(await screen.findByText('The code expired')).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('streaming the audit log', () => {
  const sink = (over = {}) => ({
    id: 's1',
    name: 'Splunk',
    url: 'https://siem.test/x',
    format: 'json',
    enabled: true,
    failures: 0,
    lag: 0,
    last_error: null,
    next_attempt_at: '2026-12-26T00:00:00Z',
    last_delivery_at: null,
    log: 'organization',
    ...over,
  });
  const setup = (
    items: object[],
    over: Route[] = [],
    props: { canWrite: boolean; installation?: boolean } = { canWrite: true },
  ) => {
    const m = mockFetch([
      ...over,
      who(),
      { path: '/api/audit/sinks', handler: () => ({ items }) },
      { path: '/api/audit/anchors', handler: () => ({ items: [], intervalMinutes: 60 }) },
    ]);
    renderWithProviders(<AuditStreaming {...props} />);
    return m;
  };
  it('a destination: what is missing is said first; then it is added and its secret shown once', async () => {
    const m = setup(
      [],
      [{ method: 'POST', path: '/api/audit/sinks', handler: () => ({ id: 's', signingSecret: 'the-secret-once' }) }],
    );
    expect(await screen.findByText(/No destinations yet/)).toBeInTheDocument();
    await click('Add destination');
    const d = await dialog();
    await userEvent.type(d.getByLabelText(/^Authentication header/), 'nonsense');
    await userEvent.click(d.getByRole('button', { name: 'Add destination' }));
    for (const e of ['Enter a name.', /Enter the HTTPS endpoint/, /Header-Name: value/])
      expect(await d.findByText(e)).toBeInTheDocument();
    expect(m.find('POST', '/api/audit/sinks')).toHaveLength(0);
    await userEvent.type(d.getByLabelText(/^Name/), 'SIEM');
    await userEvent.type(d.getByLabelText(/^Endpoint URL/), 'https://siem.test/x');
    await userEvent.clear(d.getByLabelText(/^Authentication header/));
    await userEvent.click(d.getByRole('button', { name: 'Add destination' }));
    expect(await screen.findByText('Copy the signing secret now')).toBeInTheDocument();
    expect(m.find('POST', '/api/audit/sinks')[0]!.body).toMatchObject({
      name: 'SIEM',
      url: 'https://siem.test/x',
      format: 'json',
    });
  });
  it('one that is refused, one that fails, one that is paused, and removing it', async () => {
    const m = setup(
      [sink({ failures: 3, last_error: 'HTTP 503' }), sink({ id: 's2', name: 'Off', enabled: false })],
      [
        { method: 'POST', path: '/api/audit/sinks/s1/flush', handler: () => ({ delivered: 0, error: 'still down' }) },
        { method: 'PATCH', path: '/api/audit/sinks/s2', handler: refused('Not during an emergency') },
        { method: 'DELETE', path: '/api/audit/sinks/s1', handler: () => ({ ok: true }) },
      ],
    );
    expect(await screen.findByText('Failing')).toBeInTheDocument();
    expect(screen.getByText('HTTP 503')).toBeInTheDocument();
    expect(screen.getByText('Paused')).toBeInTheDocument();
    await click('Deliver now');
    expect((await screen.findAllByText(/still down/)).length).toBeGreaterThan(0);
    await click('Resume');
    expect(await screen.findByText(/Not during an emergency/)).toBeInTheDocument();
    expect(m.find('PATCH', '/api/audit/sinks/s2')[0]!.body).toEqual({ enabled: true });
    await click('Remove Splunk');
    await userEvent.click((await dialog()).getByRole('button', { name: 'Remove destination' }));
    await waitFor(() => expect(m.find('DELETE', '/api/audit/sinks/s1')).toHaveLength(1));
  });
  it("the installation's destination: buttons only for who may change it; auditors see and change nothing", async () => {
    setup([sink({ log: 'installation' })], [], { canWrite: true });
    expect(await screen.findByText('Splunk')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Remove Splunk' })).toBeNull();
  });
  it('… and those who run the installation have them', async () => {
    setup([sink({ log: 'installation' })], [], { canWrite: true, installation: true });
    expect(await screen.findByRole('button', { name: 'Remove Splunk' })).toBeInTheDocument();
  });
  it("an anchor that matches, and one that doesn't", async () => {
    let ok = true;
    setup(
      [],
      [
        {
          method: 'POST',
          path: '/api/audit/verify-anchor',
          handler: () => ({ ok, message: ok ? 'fine' : 'The log was changed' }),
        },
      ],
      { canWrite: false },
    );
    await screen.findByText(/No destinations yet/);
    expect(screen.queryByRole('button', { name: 'Add destination' })).toBeNull();
    await userEvent.type(screen.getByLabelText('Event #'), '12x');
    expect(screen.getByLabelText('Event #')).toHaveValue('12');
    const check = screen.getByRole('button', { name: /^(Verify|Check)/ });
    expect(check).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Hash'), 'a'.repeat(64));
    await userEvent.click(check);
    expect(await screen.findByText('Intact')).toBeInTheDocument();
    ok = false;
    await userEvent.click(check);
    expect(await screen.findByText('The log was changed')).toBeInTheDocument();
  });
});

describe('emergency accounts and the data key', () => {
  const account = {
    id: 'usr_bg',
    account: 'bg-1',
    label: 'Office safe',
    createdAt: '2026-12-01T00:00:00Z',
    sealedAt: null,
    lastUsedAt: '2026-12-20T00:00:00Z',
    resealRequired: true,
    locked: true,
  };
  const list = (accounts: object[]): Route => ({
    path: '/api/emergency-access',
    handler: () => ({ accounts, activeSessions: [], maxAccounts: 2, sessionMinutes: 60 }),
  });
  const issued = {
    organization: 'demo',
    account: 'bg-2',
    password: 'only-once-shown',
    totpSecret: 'ABCD',
    otpauthUri: 'otpauth://totp/x?secret=ABCD',
    sessionMinutes: 60,
  };
  it('made and shown once; a refusal keeps the form; two are enough', async () => {
    let no = true;
    const m = mockFetch([
      who(),
      list([]),
      {
        method: 'POST',
        path: '/api/emergency-access',
        handler: () => (no ? refused('Not during an emergency')() : issued),
      },
    ]);
    const a = renderWithProviders(<EmergencyAccessCard />);
    expect(await screen.findByText('No emergency accounts')).toBeInTheDocument();
    await click('New emergency account');
    const d = await dialog();
    await userEvent.type(d.getByLabelText('Label'), 'Home');
    await userEvent.click(d.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByText(/Not during an emergency/)).toBeInTheDocument();
    no = false;
    await userEvent.click(d.getByRole('button', { name: 'Create account' }));
    expect(await screen.findByText('Seal these credentials now')).toBeInTheDocument();
    expect(m.find('POST', '/api/emergency-access')[1]!.body).toEqual({ label: 'Home' });
    a.unmount();
    mockFetch([who(), list([account, { ...account, id: 'b', label: null }])]);
    renderWithProviders(<EmergencyAccessCard />);
    expect(await screen.findAllByText(/reseal required/)).toHaveLength(2);
    expect(screen.getAllByText('Locked after failed attempts')).toHaveLength(2);
    expect(screen.getByRole('button', { name: 'New emergency account' })).toBeDisabled();
  });
  it('resealed and deleted; others only look', async () => {
    const m = mockFetch([
      who(),
      list([account]),
      { method: 'POST', path: '/api/emergency-access/usr_bg/reseal', handler: () => issued },
      { method: 'DELETE', path: '/api/emergency-access/usr_bg', handler: () => ({ ok: true }) },
    ]);
    const a = renderWithProviders(<EmergencyAccessCard />);
    await screen.findByText('Office safe');
    await click('Reseal');
    await userEvent.click((await dialog()).getByRole('button', { name: 'Issue new credentials' }));
    expect(await screen.findByText('Seal these credentials now')).toBeInTheDocument();
    await click(/sealed them/);
    await click('Delete');
    await userEvent.click((await dialog()).getByRole('button', { name: 'Delete account' }));
    await waitFor(() => expect(m.find('DELETE', '/api/emergency-access/usr_bg')).toHaveLength(1));
    a.unmount();
    mockFetch([auditor, list([account])]);
    renderWithProviders(<EmergencyAccessCard />);
    await screen.findByText('Office safe');
    for (const b of ['Reseal', 'Delete', 'New emergency account'])
      expect(screen.queryByRole('button', { name: b })).toBeNull();
  });
  it('the data key: rotated, with secrets it could not read, and refused', async () => {
    let answer: () => unknown = () => ({ version: 3, reencrypted: 7 });
    mockFetch([
      who(),
      {
        path: '/api/settings/encryption',
        handler: () => ({
          provider: 'local',
          activeVersion: 2,
          activeSince: '2026-12-01T00:00:00Z',
          history: [{ version: 1, status: 'retired', created_at: '' }],
        }),
      },
      { method: 'POST', path: '/api/settings/encryption/rotate', handler: () => answer() },
    ]);
    renderWithProviders(<EncryptionCard />);
    expect(await screen.findByText('v2')).toBeInTheDocument();
    const rotate = async () => {
      await click('Rotate key');
      await userEvent.click((await dialog()).getByRole('button', { name: 'Rotate' }));
    };
    await rotate();
    expect(await screen.findByText('Now using key v3')).toBeInTheDocument();
    answer = () => ({ version: 4, reencrypted: 6, unreadable: 1 });
    await rotate();
    expect(await screen.findByText(/1 secret could not be read/)).toBeInTheDocument();
    answer = refused('Only a super admin');
    await rotate();
    expect(await screen.findByText(/Only a super admin/)).toBeInTheDocument();
  });
  it("… and can't be rotated by who only looks", async () => {
    mockFetch([auditor, { path: '/api/settings/encryption', handler: down }]);
    renderWithProviders(<EncryptionCard />);
    expect(await screen.findByText(/The server has a problem/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Rotate key' })).toBeNull();
  });
});

describe('sign-in without a secret', () => {
  const setup = (over: Route[], write = true) => {
    const onRevoke = vi.fn();
    const m = mockFetch([who(), ...over]);
    renderWithProviders(
      <TrustedPlatforms
        agentId="agt_1"
        write={write}
        credentials={[
          {
            id: 'c1',
            client_id: 'zag_1',
            trust: { issuer: 'https://gitlab.com', claims: { project_path: 'acme/shop' } },
            created_at: '',
            last_used_at: null,
            revoked_at: null,
          },
        ]}
        onChange={() => Promise.resolve()}
        onRevoke={onRevoke}
      />,
    );
    return { m, onRevoke };
  };
  it('GitHub: exactly the repository and branch; then what to use in the job', async () => {
    const { m, onRevoke } = setup([
      {
        method: 'POST',
        path: '/api/agents/agt_1/trusts',
        handler: () => ({ clientId: 'zag_new', audience: 'https://dnb.test' }),
      },
    ]);
    await userEvent.click(await screen.findByRole('button', { name: 'Revoke' }));
    expect(onRevoke).toHaveBeenCalledWith('c1');
    await click('Add');
    const d = await dialog();
    await userEvent.type(d.getByLabelText(/^Repository/), 'acme/shop');
    await userEvent.type(d.getByLabelText(/^Only this branch/), 'main');
    await userEvent.click(d.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('Ready to use')).toBeInTheDocument();
    expect(m.find('POST', '/api/agents/agt_1/trusts')[0]!.body).toEqual({
      issuer: 'https://token.actions.githubusercontent.com',
      claims: { repository: 'acme/shop', ref: 'refs/heads/main' },
    });
  });
  it("Kubernetes: keys that are none are not sent; the server's refusal is shown", async () => {
    const { m } = setup([
      {
        method: 'POST',
        path: '/api/agents/agt_1/trusts',
        handler: refused('At most 10 for one service: revoke one first.', 'CONFLICT', 409),
      },
    ]);
    await userEvent.click(await screen.findByRole('button', { name: 'Add' }));
    const d = await dialog();
    await userEvent.selectOptions(d.getByLabelText('Where it runs'), 'kubernetes');
    await userEvent.type(d.getByLabelText(/^Namespace/), 'web');
    await userEvent.type(d.getByLabelText(/^Service account/), 'shop');
    const keys = d.getByLabelText(/^Public keys/);
    await userEvent.click(keys);
    await userEvent.paste('not json');
    await userEvent.click(d.getByRole('button', { name: 'Save' }));
    expect(await d.findByText(/Paste the whole answer/)).toBeInTheDocument();
    expect(m.find('POST', '/api/agents/agt_1/trusts')).toHaveLength(0);
    await userEvent.clear(keys);
    await userEvent.click(d.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText(/revoke one first/)).toBeInTheDocument();
    expect(m.find('POST', '/api/agents/agt_1/trusts')[0]!.body).toMatchObject({
      subject: 'system:serviceaccount:web:shop',
    });
  });
  it('who only looks has no buttons', async () => {
    setup([], false);
    expect(await screen.findByText('zag_1')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Add|Revoke/ })).toBeNull();
  });
});

describe('a passkey each time', () => {
  const app = (on: boolean) => ({ id: 'app_1', confirm_sessions: on }) as unknown as AppDetail;
  it("switched on; refused; and an owner can't switch it off on a live app", async () => {
    let no = false;
    const changed = vi.fn();
    const m = mockFetch([
      who(),
      { method: 'PATCH', path: '/api/apps/app_1', handler: () => (no ? refused('Sign in again')() : { ok: true }) },
    ]);
    const a = renderWithProviders(<PasskeyEachTimeCard app={app(false)} editable loosen onChange={changed} />);
    await userEvent.click(await screen.findByRole('switch'));
    await waitFor(() => expect(changed).toHaveBeenCalledOnce());
    expect(m.find('PATCH', '/api/apps/app_1')[0]!.body).toEqual({ confirmSessions: true });
    no = true;
    await userEvent.click(screen.getByRole('switch'));
    expect(await screen.findByText(/Sign in again/)).toBeInTheDocument();
    expect(changed).toHaveBeenCalledOnce();
    a.unmount();
    renderWithProviders(<PasskeyEachTimeCard app={app(true)} editable loosen={false} onChange={changed} />);
    expect(await screen.findByRole('switch')).toBeDisabled();
    expect(screen.getByText(/a security admin switches this off/)).toBeInTheDocument();
  });
});

describe('choosing people', () => {
  const One = () => {
    const [v, setV] = useState('usr_gone');
    return (
      <>
        <UserSelect value={v} onChange={setV} meId="usr_a" />
        <output>{v}</output>
      </>
    );
  };
  const Many = () => {
    const [v, setV] = useState<string[]>([]);
    const p = useUserPicker(true, v);
    return <UserMultiSelect picker={p} value={v} onChange={setV} label="People" />;
  };
  const alice = { id: 'usr_a', email: 'a@x.test', display_name: 'Alice' };
  it("one, several, someone who is gone, and a list that didn't load", async () => {
    let broken = false;
    mockFetch([
      who(),
      {
        path: '/api/users',
        handler: ({ url }) => (broken ? down() : { items: url.includes('ids=') ? [] : [alice], total: 1 }),
      },
    ]);
    const a = renderWithProviders(<One />);
    expect(await screen.findByRole('option', { name: /Alice \(you\)/ })).toBeInTheDocument();
    expect(await screen.findByRole('option', { name: /Unknown or deleted/ })).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByRole('combobox'), 'usr_a');
    expect(screen.getByText('usr_a')).toBeInTheDocument();
    a.unmount();
    const b = renderWithProviders(<Many />);
    await userEvent.click(await screen.findByLabelText(/Alice/));
    expect(screen.getByText('1 selected')).toBeInTheDocument();
    b.unmount();
    broken = true;
    renderWithProviders(<One />);
    expect(await screen.findByText(/People could not be loaded/)).toBeInTheDocument();
    broken = false;
    await click('Try again');
    expect(await screen.findByRole('option', { name: /Alice/ })).toBeInTheDocument();
  });
});

describe('deeper checks', () => {
  const p = (over: object) => ({ ...structuredClone(DEFAULT_DEEPER), ...over });
  it("what can't be saved, only for checks that are on", () => {
    expect(deeperErrors(DEFAULT_DEEPER)).toEqual({});
    expect(deeperErrors(p({ securityUpdates: { level: 'off', graceDays: 999 } }))).toEqual({});
    expect(
      Object.keys(
        deeperErrors(
          p({
            securityUpdates: { level: 'warn', graceDays: 91 },
            restart: { level: 'warn', graceDays: -1 },
            screenLock: { level: 'block', maxMinutes: 0 },
            localAdmins: { level: 'warn', allowed: ['x'.repeat(65)] },
            requiredSoftware: { level: 'warn', names: [] },
            forbiddenSoftware: { level: 'warn', names: ['*'] },
          }),
        ),
      ).sort(),
    ).toEqual(['allowed', 'forbiddenSoftware', 'lockMinutes', 'requiredSoftware', 'restartGrace', 'updatesGrace']);
    expect(
      deeperErrors(
        p({
          requiredSoftware: { level: 'warn', names: ['openvpn'] },
          forbiddenSoftware: { level: 'warn', names: ['OpenVPN'] },
        }),
      ).forbiddenSoftware,
    ).toMatch(/also required/);
    expect(
      deeperErrors(p({ requiredSoftware: { level: 'warn', names: Array.from({ length: 51 }, (_, i) => `prog${i}`) } }))
        .requiredSoftware,
    ).toMatch(/At most 50/);
  });
  it('says what changes, and keeps the limits of a check that is off', () => {
    const now = p({ screenLock: { level: 'block', maxMinutes: 5 }, restart: { level: 'off', graceDays: 99 }, os: [] });
    expect(deeperChanges(now, DEFAULT_DEEPER).join('\n')).toMatch(
      /Screen locks by itself: off → block[^]*no computers/,
    );
    expect(deeperToSave(now, DEFAULT_DEEPER).restart).toEqual({ ...DEFAULT_DEEPER.restart, level: 'off' });
  });
  it('switched on in the form; read-only for others', async () => {
    const Form = ({ ro = false }) => {
      const [v, setV] = useState(DEFAULT_DEEPER);
      return (
        <DeeperChecks
          value={v}
          onChange={setV}
          disabled={ro}
          errors={{ lockMinutes: 'Whole minutes from 1 to 240.' }}
        />
      );
    };
    const a = render(<Form />);
    expect(screen.queryByLabelText(/Locks at most after/)).toBeNull();
    await userEvent.selectOptions(screen.getByLabelText('Screen locks by itself'), 'warn');
    expect(screen.getByLabelText(/Locks at most after/)).toBeInTheDocument();
    expect(screen.getByText('Whole minutes from 1 to 240.')).toBeInTheDocument();
    a.unmount();
    render(<Form ro />);
    expect(screen.getByLabelText('Screen locks by itself')).toBeDisabled();
  });
});

describe('small parts', () => {
  it('a decision: why and what to do; a check that passed, warns or fails', () => {
    const { rerender } = render(
      <DecisionDetails reasons={['Your device is not registered.']} remediation={['Register it.']} />,
    );
    expect(within(screen.getByLabelText('Reasons')).getByText(/not registered/)).toBeInTheDocument();
    expect(within(screen.getByLabelText('How to fix')).getByText('Register it.')).toBeInTheDocument();
    rerender(<DecisionDetails reasons={[]} remediation={[]} />);
    expect(screen.queryByText('Why')).toBeNull();
    rerender(
      <ul>
        <CheckLine passed title="Disk" message="ok" remediation="never shown" />
        <CheckLine passed={false} title="Firewall" message="off" severity="advisory" />
        <CheckLine passed={false} title="EDR" message="not running" remediation="Start it" />
      </ul>,
    );
    expect(screen.getByText('Pass')).toBeInTheDocument();
    expect(screen.getByText('Warning')).toBeInTheDocument();
    expect(screen.getByText('Fail')).toBeInTheDocument();
    expect(screen.queryByText(/never shown/)).toBeNull();
    expect(screen.getByText('How to fix: Start it')).toBeInTheDocument();
  });
  it('a console line: connecting, connected, ended with a way back', async () => {
    const again = vi.fn();
    const line = (state: string, reason = '') =>
      ({ state, reason }) as unknown as Parameters<typeof ConsoleState>[0]['line'];
    const { rerender } = render(<ConsoleState line={line('connecting')} onAgain={again} />);
    expect(screen.getByText('Connecting…')).toBeInTheDocument();
    rerender(<ConsoleState line={line('ready')} onAgain={again} />);
    expect(screen.getByText('Connected')).toBeInTheDocument();
    rerender(<ConsoleState line={line('ended', 'Your access session ended.')} onAgain={again} />);
    expect(screen.getByText(/access session ended/)).toBeInTheDocument();
    await click('Connect again');
    expect(again).toHaveBeenCalledOnce();
  });
  it("a guest's state, and the link that could or couldn't be emailed", () => {
    const g = (over: Partial<Guest>) =>
      guestState({
        status: 'active',
        confirmed_at: '2026-01-01',
        expires_at: '2999-01-01',
        invited: false,
        ...over,
      } as Guest).label;
    expect(g({ status: 'disabled' })).toBe('ended');
    expect(g({ expires_at: '2020-01-01' })).toBe('ended');
    expect(g({ confirmed_at: null })).toBe('waiting for the sponsor');
    expect(g({})).not.toBe('ended');
    const { rerender } = render(
      <GuestLinkModal link={{ inviteUrl: 'https://x/guest#token=1', emailed: false }} onClose={() => undefined} />,
    );
    expect(screen.getByText(/could not be emailed/)).toBeInTheDocument();
    rerender(
      <GuestLinkModal link={{ inviteUrl: 'https://x/guest#token=1', emailed: true }} onClose={() => undefined} />,
    );
    expect(screen.getByText(/was emailed/)).toBeInTheDocument();
  });
  it('the frame around sign-in pages', () => {
    renderWithProviders(
      <AuthShell footer="Below">
        <p>Inside</p>
      </AuthShell>,
    );
    expect(screen.getByText('Inside')).toBeInTheDocument();
    expect(screen.getByText('Below')).toBeInTheDocument();
  });
});
