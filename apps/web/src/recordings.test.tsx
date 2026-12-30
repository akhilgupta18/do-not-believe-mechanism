import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { Route, Routes } from 'react-router-dom';
import { SignInCard } from './components/SignInCard';
import RecordingPage from './pages/admin/Recording';
import RecordingsPage from './pages/admin/Recordings';
import { mockFetch, renderWithProviders, session, user } from './test/utils';
import type { AppDetail, AppSignIn, RecordingRow } from './lib/types';

// jsdom has no canvas: what is written to the terminal is what counts here.
const term = vi.hoisted(() => ({ written: [] as string[], sizes: [] as number[][], resets: 0 }));
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    open() {}
    dispose() {}
    clear() {}
    write(s: string, then?: () => void) {
      if (s === '\u001bc') {
        term.resets++;
        term.written = [];
      } else if (s) term.written.push(s);
      then?.();
    }
    resize(c: number, r: number) {
      term.sizes.push([c, r]);
    }
  },
}));
vi.mock('@xterm/xterm/css/xterm.css', () => ({}));
afterEach(() => {
  vi.unstubAllGlobals();
  term.written = [];
  term.sizes = [];
});

const app = (o: Partial<AppDetail>) => ({ id: 'app_1', name: 'Build server', app_type: 'ssh', ...o }) as AppDetail;
const admin = () =>
  session({
    user: user({ roles: ['user', 'security_admin'], permissions: ['apps:read', 'apps:write', 'recordings:read'] }),
  });
const row = (o: Partial<RecordingRow> = {}): RecordingRow => ({
  id: 'rec_1',
  app_id: 'app_1',
  app_name: 'Build server',
  actor_type: 'user',
  actor_id: 'u',
  actor_label: 'alice@example.test',
  kind: 'ssh',
  login: 'deploy',
  started_at: '2026-12-25T10:00:00.000Z',
  ended_at: '2026-12-25T10:05:00.000Z',
  end_reason: 'the connection was closed',
  events: 3,
  bytes: '100',
  incomplete: false,
  ...o,
});
const show = (r: object) => {
  mockFetch([
    { path: '/api/auth/session', handler: admin },
    { path: '/api/recordings/rec_1', handler: () => r },
  ]);
  renderWithProviders(
    <Routes>
      <Route path="/admin/recordings/:id" element={<RecordingPage />} />
    </Routes>,
    { route: '/admin/recordings/rec_1' },
  );
};

describe('sign-in by DNB (app detail)', () => {
  it('SSH: reads the host key, saves the logins, and shows the key for the server', async () => {
    const saved: AppSignIn = {
      kind: 'ssh',
      configured: true,
      record: true,
      settings: { logins: ['deploy', 'ops'], hostKey: 'SHA256:abc' },
      caKey: 'ssh-ed25519 AAAA dnb-build',
    };
    const m = mockFetch([
      { path: '/api/auth/session', handler: admin },
      { method: 'POST', path: '/api/apps/app_1/sign-in/host-key', handler: () => ({ hostKey: 'SHA256:abc' }) },
      { method: 'POST', path: '/api/apps/app_1/sign-in/test', handler: () => ({ ok: false, message: 'no key there' }) },
      { method: 'PUT', path: '/api/apps/app_1/sign-in', handler: () => saved },
      { path: '/api/apps/app_1/sign-in', handler: () => ({ kind: 'ssh', configured: false }) },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<SignInCard app={app({})} editable />);
    await u.click(await screen.findByRole('button', { name: 'Set up' }));
    await u.type(screen.getByLabelText(/People may sign in as/), 'deploy, ops');
    await u.click(screen.getByRole('button', { name: 'Read it from the server' }));
    await waitFor(() => expect(screen.getByLabelText(/Host key/)).toHaveValue('SHA256:abc'));
    await u.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('ssh-ed25519 AAAA dnb-build')).toBeInTheDocument();
    expect(m.calls.find((c) => c.method === 'PUT')!.body).toEqual({
      kind: 'ssh',
      record: true,
      watch: false,
      logins: ['deploy', 'ops'],
      hostKey: 'SHA256:abc',
    });
    await u.click(screen.getByRole('button', { name: 'Test sign-in' }));
    expect(await screen.findByText('no key there')).toBeInTheDocument();
  });
  it('PostgreSQL: an empty password keeps the saved one; a changed address is pointed out', async () => {
    const now: AppSignIn = {
      kind: 'postgres',
      configured: true,
      needsSaving: true,
      record: false,
      settings: { user: 'mgr', role: 'readonly', database: 'app', tls: 'require' },
    };
    const m = mockFetch([
      { path: '/api/auth/session', handler: admin },
      { method: 'PUT', path: '/api/apps/app_1/sign-in', handler: () => ({ ...now, needsSaving: false }) },
      { path: '/api/apps/app_1/sign-in', handler: () => now },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<SignInCard app={app({ app_type: 'database' })} editable />);
    expect(await screen.findByText('Nobody can open this app right now')).toBeInTheDocument();
    expect(screen.getByText('On, not recorded')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Change' }));
    await u.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(m.calls.find((c) => c.method === 'PUT')!.body).toEqual({
        kind: 'postgres',
        record: false,
        watch: false,
        user: 'mgr',
        role: 'readonly',
        database: 'app',
        tls: 'require',
      }),
    );
  });
  it('Kubernetes: groups, namespaces and the token; what is recorded there shows as a terminal of a pod', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: admin },
      {
        method: 'PUT',
        path: '/api/apps/app_1/sign-in',
        handler: () => ({
          kind: 'kubernetes',
          configured: true,
          record: true,
          settings: { groups: ['dnb:dev'], namespaces: ['web', 'shop'] },
        }),
      },
      { path: '/api/apps/app_1/sign-in', handler: () => ({ kind: 'kubernetes', configured: false }) },
    ]);
    const u = userEvent.setup();
    const page = renderWithProviders(<SignInCard app={app({ app_type: 'kubernetes' })} editable />);
    await u.click(await screen.findByRole('button', { name: 'Set up' }));
    await u.type(screen.getByLabelText(/Groups people get/), 'dnb:dev');
    await u.type(screen.getByLabelText(/Only these namespaces/), 'web, shop');
    await u.type(screen.getByLabelText(/Token of the service account/), 'x'.repeat(24));
    await u.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('web, shop')).toBeInTheDocument();
    expect(m.calls.find((c) => c.method === 'PUT')!.body).toEqual({
      kind: 'kubernetes',
      record: true,
      watch: false,
      groups: ['dnb:dev'],
      namespaces: ['web', 'shop'],
      token: 'x'.repeat(24),
    });
    page.unmount();
    show({
      recording: row({ kind: 'kubernetes', login: 'web/shop-1' }),
      next: null,
      upTo: 1,
      events: [
        { t: 0, k: 'start', c: 1, kind: 'exec', command: 'ls /' },
        { t: 1, k: 'out', c: 1, d: 'bin etc' },
      ],
    });
    expect(await screen.findByText('web/shop-1')).toBeInTheDocument();
    expect(screen.getByText('bin etc')).toBeInTheDocument();
  }, 15_000);
  it("nothing for apps DNB can't sign in to", async () => {
    mockFetch([
      { path: '/api/auth/session', handler: admin },
      { path: '/api/apps/app_1/sign-in', handler: () => ({ kind: null, configured: false }) },
    ]);
    const { container } = renderWithProviders(
      <>
        <SignInCard app={app({ app_type: 'web' })} editable />
        <SignInCard app={app({ app_type: 'database' })} editable />
      </>,
    );
    await waitFor(() => expect(container.querySelector('#sign-in')).toBeNull());
  });
});

describe('recordings', () => {
  it('the list, and older ones', async () => {
    const m = mockFetch([
      { path: '/api/auth/session', handler: admin },
      {
        path: '/api/recordings',
        handler: (c: { url?: string }) =>
          String(c.url ?? '').includes('before')
            ? { items: [row({ id: 'rec_0', actor_label: 'old@example.test' })], more: false }
            : { items: [row({ incomplete: true })], more: true },
      },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<RecordingsPage />);
    expect(await screen.findByRole('link', { name: /Open the recording of alice/ })).toHaveAttribute(
      'href',
      '/admin/recordings/rec_1',
    );
    expect(screen.getByText('Incomplete')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Show older ones' }));
    expect(await screen.findByRole('link', { name: /Open the recording of old@example.test/ })).toBeInTheDocument();
    expect(
      screen.getByRole('link', { name: /Open the recording of alice/ }),
      'the newer ones stay',
    ).toBeInTheDocument();
    expect(m.calls.some((c) => c.path === '/api/recordings' && /before=/.test(c.url))).toBe(true);
  });
  it('a terminal is replayed; going back starts from the beginning', async () => {
    show({
      recording: row(),
      next: null,
      events: [
        { t: 0, k: 'start', c: 1, kind: 'shell', cols: 80, rows: 24 },
        { t: 10, k: 'out', c: 1, d: 'hello ' },
        { t: 20, k: 'out', c: 1, d: 'world' },
        { t: 30, k: 'exit', c: 1, code: 0 },
      ],
    });
    const u = userEvent.setup();
    await screen.findByText('Exit code 0');
    await waitFor(() => expect(term.written.join('')).toBe('hello world'));
    expect(term.sizes[0]).toEqual([80, 24]);
    const before = term.resets;
    await u.click(screen.getByRole('button', { name: 'Play' }));
    await waitFor(() => expect(term.resets).toBe(before + 1));
    await waitFor(() => expect(term.written.join('')).toBe('hello world'));
  });
  it('a command with its input and output, and a file transfer', async () => {
    show({
      recording: row({ incomplete: true }),
      next: null,
      events: [
        { t: 0, k: 'start', c: 1, kind: 'exec', command: 'bash -s' },
        { t: 1, k: 'in', c: 1, d: 'rm -rf x' },
        { t: 2, k: 'cut', c: 1, of: 'out' },
        { t: 3, k: 'start', c: 2, kind: 'subsystem', command: 'sftp' },
        { t: 4, k: 'end', c: 2, bytesIn: 5, bytesOut: 6 },
      ],
    });
    expect(await screen.findByText('bash -s')).toBeInTheDocument();
    expect(screen.getByText('rm -rf x')).toBeInTheDocument();
    expect(screen.getByText('Only the first part was recorded.')).toBeInTheDocument();
    expect(screen.getByText(/5 bytes sent, 6 bytes received/)).toBeInTheDocument();
  });
  it('database statements with how they ended', async () => {
    show({
      recording: row({ kind: 'postgres', login: 'app' }),
      next: null,
      events: [
        { t: 0, k: 'query', sql: 'DELETE FROM a' },
        { t: 1, k: 'prepare', name: 's1', sql: 'SELECT $1' },
        { t: 1, k: 'run', name: 's1' },
        { t: 1, k: 'done', tag: 'DELETE 5' },
        { t: 2, k: 'error', message: 'no such table' },
        { t: 3, k: 'problem', message: 'refused' },
      ],
    });
    expect(await screen.findByText('DELETE FROM a')).toBeInTheDocument();
    expect(screen.getByText('Prepared as s1')).toBeInTheDocument();
    expect(screen.getByText('Ran s1')).toBeInTheDocument();
    expect(screen.getByText('DELETE 5')).toBeInTheDocument();
    expect(screen.getByText('no such table')).toBeInTheDocument();
    expect(screen.getByText('refused')).toBeInTheDocument();
  });
  it('a waiting session: let it start, see what is new, end it', async () => {
    let part = {
      recording: row({ ended_at: null, waiting: true, watched_by: null }),
      next: null as number | null,
      upTo: 0,
      events: [] as object[],
    };
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          session({
            user: user({ roles: ['user', 'security_admin'], permissions: ['recordings:read', 'sessions:write'] }),
          }),
      },
      { path: '/api/recordings/rec_1', handler: () => part },
      {
        method: 'POST',
        path: '/api/recordings/rec_1/watch',
        handler: () => {
          part = {
            ...part,
            recording: row({ ended_at: null, waiting: false, watched_by: 'boss@example.test' }),
            upTo: 1,
            events: [
              { t: 0, k: 'start', c: 1, kind: 'shell', cols: 80, rows: 24 },
              { t: 1, k: 'out', c: 1, d: 'live!' },
            ],
          };
          return { ok: true };
        },
      },
      { method: 'POST', path: '/api/recordings/rec_1/stop', handler: () => ({ ok: true }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/recordings/:id" element={<RecordingPage />} />
      </Routes>,
      { route: '/admin/recordings/rec_1' },
    );
    const u = userEvent.setup();
    await u.click(await screen.findByRole('button', { name: 'Let it start, and watch' }));
    await waitFor(() => expect(term.written.join('')).toBe('live!'));
    expect(screen.getByText('Live')).toBeInTheDocument();
    expect(screen.getByText('boss@example.test watches this session.')).toBeInTheDocument();
    part = { ...part, upTo: 2, events: [{ t: 9, k: 'out', c: 1, d: ' more' }] };
    await waitFor(() => expect(term.written.join('')).toMatch(/^live! more/));
    await u.click(screen.getByRole('button', { name: 'End session' }));
    await u.type(await screen.findByLabelText('Reason (optional)'), 'enough');
    await u.click(screen.getAllByRole('button', { name: 'End session' }).at(-1)!);
    await waitFor(() => expect(m.find('POST', '/api/recordings/rec_1/stop')[0]!.body).toEqual({ reason: 'enough' }));
  }, 15_000);
});
