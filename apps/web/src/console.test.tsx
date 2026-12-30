import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App';
import { json, mockFetch, renderWithProviders, session, user } from './test/utils';

const term = vi.hoisted(() => ({ written: '', onData: undefined as ((d: string) => void) | undefined }));
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 80;
    rows = 24;
    open() {}
    dispose() {}
    focus() {}
    resize() {}
    onResize() {}
    onData(f: (d: string) => void) {
      term.onData = f;
    }
    write(d: Uint8Array) {
      term.written += new TextDecoder().decode(d);
    }
  },
}));
vi.mock('@xterm/xterm/css/xterm.css', () => ({}));

class Line {
  static all: Line[] = [];
  readyState = 1;
  sent: (string | Uint8Array)[] = [];
  url: string;
  binaryType = '';
  onopen?: () => void;
  onmessage?: (e: { data: unknown }) => void;
  onclose?: ((e: { reason: string }) => void) | null;
  constructor(url: string) {
    this.url = url;
    Line.all.push(this);
    setTimeout(() => this.onopen?.(), 0);
  }
  send(d: string | Uint8Array) {
    this.sent.push(d);
  }
  close() {
    this.readyState = 3;
  }
  say(m: object) {
    act(() => this.onmessage?.({ data: JSON.stringify(m) }));
  }
  hangUp(reason: string) {
    act(() => {
      this.readyState = 3;
      this.onclose?.({ reason });
    });
  }
  asked() {
    return this.sent.filter((d) => typeof d === 'string').map((d) => JSON.parse(d) as Record<string, unknown>);
  }
}
beforeEach(() => {
  Line.all = [];
  term.written = '';
  vi.stubGlobal('WebSocket', Line);
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  );
});
afterEach(() => vi.unstubAllGlobals());

const decision = { outcome: 'ALLOW', code: 'ALLOWED', reasons: [], remediation: [], obligations: {} };
const setup = (browser: object | undefined, access?: () => unknown) => {
  let n = 0;
  const m = mockFetch([
    {
      path: '/api/auth/session',
      handler: () => session({ isAdmin: false, user: user({ roles: ['user'], permissions: ['portal:use'] }) }),
    },
    {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'u', email: 'bob@example.test', displayName: 'Bob', groups: [], authStrength: 'mfa' },
        device: null,
        requiredActions: [],
        demoCountry: null,
      }),
    },
    {
      path: '/api/portal/apps',
      handler: () => ({
        items: [
          {
            id: 'app_1',
            name: 'Build server',
            description: '',
            icon: '',
            appType: 'ssh',
            sensitivity: 'low',
            environment: 'production',
            alias: 'build',
            entitled: true,
            status: 'available',
            decision,
            browser,
          },
        ],
      }),
    },
    { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
    {
      method: 'POST',
      path: '/api/portal/apps/app_1/access',
      handler: (c: { body?: unknown }) =>
        (c.body as { browser?: boolean }).browser
          ? (access?.() ??
            json(201, { sessionId: 'as_1', decision, launch: { kind: 'ssh', step: 'browser', ticket: `t${++n}` } }))
          : {
              decision,
              launch: { kind: 'ssh', step: 'start', command: 'dnb connect build', usage: 'ssh', localPort: 2222 },
            },
    },
  ]);
  return m;
};

describe('an app in the browser', () => {
  it('a terminal: from the portal, as the chosen login; typing goes out, output comes in; it can connect again', async () => {
    setup({ kind: 'ssh', recorded: true, watched: true, logins: ['deploy', 'ops'] });
    const u = userEvent.setup();
    renderWithProviders(<App />, { route: '/portal' });
    await u.click(await screen.findByRole('button', { name: /Open Build server/ }));
    await u.click(await screen.findByRole('link', { name: 'Open in the browser' }));
    await u.selectOptions(await screen.findByLabelText('Sign in as'), 'ops');
    expect(screen.getByText('What you do is recorded.')).toBeInTheDocument();
    expect(screen.getByText(/when a colleague watches it/)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Connect' }));
    await waitFor(() => expect(Line.all[0]?.asked()[0]).toEqual({ ticket: 't1', login: 'ops' }));
    const line = Line.all[0]!;
    expect(line.url).toMatch(/^ws:.*\/api\/portal\/console$/);
    expect(screen.getByText('Connecting…')).toBeInTheDocument();
    line.say({ t: 'ready' });
    expect(await screen.findByText('Connected')).toBeInTheDocument();
    expect(line.asked()).toContainEqual({ t: 'resize', cols: 80, rows: 24 });
    act(() => line.onmessage?.({ data: new TextEncoder().encode('hello é').buffer }));
    await waitFor(() => expect(term.written).toBe('hello é'));
    term.onData!('ls\r');
    expect(new TextDecoder().decode(line.sent.at(-1) as Uint8Array)).toBe('ls\r');
    line.say({ t: 'end', reason: 'The session has ended.' });
    line.hangUp('');
    expect(await screen.findByText(/The session has ended\./)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Connect again' }));
    await waitFor(() => expect(Line.all[1]?.asked()[0]).toEqual({ ticket: 't2', login: 'ops' }));
  }, 15_000);

  it('SQL: results, nulls and limits are shown; errors; a running statement can be stopped', async () => {
    setup({ kind: 'postgres', recorded: true, watched: false, database: 'shop' });
    const u = userEvent.setup();
    renderWithProviders(<App />, { route: '/portal/console/app_1' });
    expect(await screen.findByLabelText('Database')).toHaveValue('shop');
    await u.click(screen.getByRole('button', { name: 'Connect' }));
    await waitFor(() => expect(Line.all[0]?.asked()[0]).toEqual({ ticket: 't1', database: 'shop' }));
    const line = Line.all[0]!;
    line.say({ t: 'ready' });
    await u.type(await screen.findByLabelText(/SQL for shop/), 'SELECT 1');
    await u.click(screen.getByRole('button', { name: 'Run' }));
    expect(line.asked().at(-1)).toEqual({ t: 'query', sql: 'SELECT 1' });
    await u.click(screen.getByRole('button', { name: 'Stop' }));
    expect(line.asked().at(-1)).toEqual({ t: 'cancel' });
    line.say({ t: 'error', message: 'canceling statement', hint: 'as you asked' });
    expect(await screen.findByText('canceling statement')).toBeInTheDocument();
    await u.type(screen.getByLabelText(/SQL for shop/), '{Control>}{Enter}{/Control}');
    expect(line.asked().filter((m) => m.t === 'query')).toHaveLength(2);
    line.say({
      t: 'done',
      results: [
        { command: 'SELECT', count: 5000, columns: ['a', 'b'], rows: [['one', null]], more: true },
        { command: 'CREATE', count: null, columns: [], rows: [], more: false },
      ],
    });
    expect(await screen.findByText('one')).toBeInTheDocument();
    expect(screen.getByText('null')).toBeInTheDocument();
    expect(screen.getByText(/5000 rows, the first 1 are shown/)).toBeInTheDocument();
    expect(screen.getByText('CREATE: Done')).toBeInTheDocument();
    line.hangUp('access revoked: policy');
    expect(await screen.findByText(/access revoked/)).toBeInTheDocument();
  }, 15_000);

  it('says why access is refused, and which apps have no page like this', async () => {
    setup({ kind: 'ssh', recorded: false, watched: false, logins: ['deploy'] }, () =>
      json(403, {
        error: {
          code: 'DEVICE_POSTURE_FAILED',
          message: 'no',
          details: { ...decision, outcome: 'DENY', reasons: ['Your disk is not encrypted.'] },
        },
      }),
    );
    const u = userEvent.setup();
    const page = renderWithProviders(<App />, { route: '/portal/console/app_1' });
    await u.click(await screen.findByRole('button', { name: 'Connect' }));
    expect(await screen.findByText('Your disk is not encrypted.')).toBeInTheDocument();
    expect(Line.all).toHaveLength(0);
    page.unmount();
    setup(undefined);
    renderWithProviders(<App />, { route: '/portal/console/app_1' });
    expect(await screen.findByText("This app can't be opened in the browser")).toBeInTheDocument();
  });
});
