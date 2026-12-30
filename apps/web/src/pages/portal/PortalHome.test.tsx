import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useLocation } from 'react-router-dom';
import { App } from '../../App';
import { json, mockFetch, renderWithProviders, session, user } from '../../test/utils';

afterEach(() => vi.unstubAllGlobals());

const decision = {
  outcome: 'DENY',
  code: 'DEVICE_POSTURE_FAILED',
  obligations: {},
  reasons: [
    'Engineering → source code & dashboards requires a healthy device.',
    'Your device failed security checks: disk encryption.',
  ],
  remediation: ['Turn on BitLocker, then re-run the posture check.'],
};

describe('Portal', () => {
  it('shows plain-language denial reasons, remediation and a fix CTA after a 403', async () => {
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          session({
            isAdmin: false,
            user: user({
              id: 'usr_bob',
              displayName: 'Bob Finance',
              email: 'bob@demo.dnb.local',
              roles: ['user'],
              permissions: ['portal:use'],
              authStrength: 'mfa',
            }),
          }),
      },
      {
        path: '/api/portal/me',
        handler: () => ({
          user: {
            id: 'usr_bob',
            email: 'bob@demo.dnb.local',
            displayName: 'Bob Finance',
            groups: ['Finance'],
            authStrength: 'mfa',
          },
          device: {
            id: 'dev_bob_win',
            name: "Bob's ThinkPad",
            osType: 'windows',
            osVersion: '10.0.22631',
            managed: true,
            posture: 'blocked',
            failedChecks: ['disk_encryption'],
            lastCheckinAt: new Date().toISOString(),
            checks: [],
          },
          requiredActions: [
            {
              kind: 'fix_posture',
              title: 'Fix your device posture',
              description: 'Some security checks failed on this device.',
            },
          ],
          demoCountry: null,
        }),
      },
      {
        path: '/api/portal/apps',
        handler: () => ({
          items: [
            {
              id: 'app_gitlab',
              name: 'GitLab',
              description: 'Source code and CI/CD',
              icon: '🦊',
              appType: 'web',
              sensitivity: 'high',
              environment: 'production',
              alias: 'gitlab',
              entitled: true,
              status: 'action_required',
              decision,
            },
            {
              id: 'app_payroll',
              name: 'Payroll',
              description: 'Payroll',
              icon: '💶',
              appType: 'web',
              sensitivity: 'critical',
              environment: 'production',
              alias: 'payroll',
              entitled: false,
              status: 'denied',
              decision: { ...decision, code: 'NOT_ENTITLED' },
            },
          ],
        }),
      },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      {
        method: 'POST',
        path: '/api/portal/apps/app_gitlab/access',
        handler: () =>
          json(403, {
            error: {
              code: 'DEVICE_POSTURE_FAILED',
              message: decision.reasons[1],
              details: decision,
              requestId: 'req-deny-1',
            },
          }),
      },
    ]);
    const u = userEvent.setup();
    renderWithProviders(<App />, { route: '/portal' });

    expect(await screen.findByText('Fix your device posture')).toBeInTheDocument();
    const card = await screen.findByRole('button', { name: /Open GitLab — Action required/ });
    expect(screen.queryByRole('button', { name: /Payroll/ })).not.toBeInTheDocument();

    await u.click(card);
    const dialog = await screen.findByRole('dialog', { name: "You can't open GitLab right now" });
    expect(m.find('POST', '/api/portal/apps/app_gitlab/access')[0]!.headers['x-csrf-token']).toBe('csrf-test-token');
    const reasons = within(dialog).getByRole('list', { name: 'Reasons' });
    expect(within(reasons).getByText(/failed security checks: disk encryption/)).toBeInTheDocument();
    const fixes = within(dialog).getByRole('list', { name: 'How to fix' });
    expect(within(fixes).getByText(/Turn on BitLocker/)).toBeInTheDocument();
    expect(within(dialog).getByText('Reference: req-deny-1')).toBeInTheDocument();
    expect(within(dialog).getByRole('link', { name: /How to fix: go to My device/ })).toHaveAttribute(
      'href',
      '/portal/device',
    );

    // Esc closes the dialog.
    await u.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    // Not-entitled apps appear behind the toggle with request guidance.
    await u.click(screen.getByRole('switch', { name: /Show apps I can't access/ }));
    await u.click(screen.getByRole('button', { name: /Request access to Payroll/ }));
    expect(await screen.findByRole('dialog', { name: 'Request access to Payroll' })).toBeInTheDocument();
  });

  it('"Verify with MFA" signs in again and comes straight back to the app that asked for it', async () => {
    let signedIn = true;
    const mfaDecision = {
      outcome: 'REQUIRE_MFA',
      code: 'MFA_REQUIRED',
      obligations: {},
      reasons: ['This app requires multi-factor authentication (MFA).'],
      remediation: ['Complete the MFA prompt to continue.'],
    };
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          signedIn
            ? session({
                isAdmin: false,
                user: user({ roles: ['user'], permissions: ['portal:use'], authStrength: 'password' }),
              })
            : session({ user: null, isAdmin: false }),
      },
      { path: '/api/auth/providers', handler: () => ({ local: true, providers: [] }) },
      {
        path: '/api/portal/me',
        handler: () => ({
          user: { id: 'u', email: 'bob@demo.dnb.local', displayName: 'Bob', groups: [], authStrength: 'password' },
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
              id: 'app_gitlab',
              name: 'GitLab',
              description: '',
              icon: '',
              appType: 'web',
              sensitivity: 'high',
              environment: 'production',
              alias: 'gitlab',
              entitled: true,
              status: 'action_required',
              decision: mfaDecision,
            },
          ],
        }),
      },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      {
        method: 'POST',
        path: '/api/portal/apps/app_gitlab/access',
        handler: () => json(403, { error: { code: 'MFA_REQUIRED', message: 'MFA required', details: mfaDecision } }),
      },
      {
        method: 'POST',
        path: '/api/auth/logout',
        handler: () => {
          signedIn = false;
          return { ok: true };
        },
      },
    ]);
    const u = userEvent.setup();
    const Where = () => {
      const l = useLocation();
      return <output data-testid="where">{l.pathname + l.search}</output>;
    };
    renderWithProviders(
      <>
        <App />
        <Where />
      </>,
      { route: '/portal' },
    );
    await u.click(await screen.findByRole('button', { name: /Open GitLab/ }));
    await u.click(await screen.findByRole('button', { name: 'Verify with MFA' }));
    expect(await screen.findByRole('heading', { name: /Sign in/ })).toBeInTheDocument();
    expect(m.find('POST', '/api/auth/logout')).toHaveLength(1);
    // The sign-in page carries the way back to this app (re-run the launch after MFA).
    const where = new URL(screen.getByTestId('where').textContent!, 'http://x');
    expect(where.pathname).toBe('/login');
    expect(where.searchParams.get('next')).toBe('/portal?launch=gitlab');
  });
});

describe('portal launch links (review 2026-12-09, #14)', () => {
  const routes = () => [
    {
      path: '/api/auth/session',
      handler: () => session({ isAdmin: false, user: user({ roles: ['user'], permissions: [] }) }),
    },
    {
      path: '/api/portal/me',
      handler: () => ({
        user: { id: 'usr_admin', email: 'a@b', displayName: 'A', groups: [], authStrength: 'mfa' },
        device: null,
        requiredActions: [],
        demoCountry: null,
      }),
    },
    { path: '/api/portal/apps', handler: () => ({ items: [] }) },
    { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
    { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
  ];
  it('never repeats arbitrary link text in an error', async () => {
    mockFetch(routes());
    renderWithProviders(<App />, { route: '/portal?launch=Your%20account%20is%20locked.%20Call%20555-0100' });
    expect(await screen.findByText('That application is not available to you.')).toBeInTheDocument();
    expect(screen.queryByText(/555-0100/)).not.toBeInTheDocument();
  });
  it('names a real-looking alias', async () => {
    mockFetch(routes());
    renderWithProviders(<App />, { route: '/portal?launch=team-wiki' });
    expect(await screen.findByText('No application "team-wiki" is available to you.')).toBeInTheDocument();
  });
});

describe('portal: times in reasons are local (UTC rule)', () => {
  it("the short reason on an unavailable app shows the viewer's time zone, not UTC", async () => {
    const tz = process.env.TZ;
    process.env.TZ = 'Asia/Kolkata';
    try {
      mockFetch([
        {
          path: '/api/auth/session',
          handler: () => session({ isAdmin: false, user: user({ roles: ['user'], permissions: [] }) }),
        },
        {
          path: '/api/portal/me',
          handler: () => ({
            user: { id: 'usr_admin', email: 'a@b', displayName: 'A', groups: [], authStrength: 'mfa' },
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
                id: 'app_payroll',
                name: 'Payroll',
                description: 'Payroll',
                icon: '💶',
                appType: 'web',
                sensitivity: 'critical',
                environment: 'production',
                alias: 'payroll',
                entitled: true,
                status: 'denied',
                decision: {
                  outcome: 'DENY',
                  code: 'RECENT_RECOVERY',
                  obligations: {},
                  reasons: ['Your sign-in was reset recently, so Payroll stays closed until 2026-12-10 15:00 UTC.'],
                  remediation: [],
                },
              },
            ],
          }),
        },
        { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
        { path: '/api/portal/identity-checks', handler: () => ({ items: [] }) },
      ]);
      renderWithProviders(<App />, { route: '/portal' });
      const hint = await screen.findByText(/stays closed until/);
      expect(hint.textContent).not.toContain('UTC');
      expect(hint.textContent).toMatch(/GMT\+5:30|IST/);
    } finally {
      if (tz === undefined) delete process.env.TZ;
      else process.env.TZ = tz;
    }
  });

  it('dnb connect: first how to start the client, then, through its link, a code only that client can use', async () => {
    const challenge = 'A'.repeat(43);
    const ok = { outcome: 'ALLOW', code: 'ALLOWED', obligations: {}, reasons: [], remediation: [] };
    const m = mockFetch([
      {
        path: '/api/auth/session',
        handler: () =>
          session({
            isAdmin: false,
            user: user({ roles: ['user'], permissions: ['portal:use'], authStrength: 'mfa' }),
          }),
      },
      {
        path: '/api/portal/me',
        handler: () => ({
          user: {
            id: 'usr_alice',
            email: 'alice@demo.dnb.local',
            displayName: 'Alice',
            groups: [],
            authStrength: 'mfa',
          },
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
              id: 'app_echo',
              name: 'Echo',
              description: '',
              icon: '🧪',
              appType: 'tcp',
              sensitivity: 'low',
              environment: 'production',
              alias: 'echo',
              entitled: true,
              status: 'available',
              decision: ok,
            },
          ],
        }),
      },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      {
        method: 'POST',
        path: '/api/portal/apps/app_echo/access',
        handler: (r) =>
          (r.body as { connect?: string }).connect
            ? json(201, {
                sessionId: 'as_1',
                decision: ok,
                launch: {
                  kind: 'tcp',
                  step: 'code',
                  code: 'K7QMD-2XWFA',
                  expiresInSeconds: 300,
                  localPort: 18443,
                  usage: 'nc 127.0.0.1 18443',
                },
              })
            : {
                decision: ok,
                launch: {
                  kind: 'tcp',
                  step: 'start',
                  localPort: 18443,
                  usage: 'nc 127.0.0.1 18443',
                  command: 'dnb connect echo --local-port 18443 --url https://dnb.example',
                },
              },
      },
    ]);
    const u = userEvent.setup();
    const { unmount } = renderWithProviders(<App />, { route: '/portal' });
    await u.click(await screen.findByRole('button', { name: /^Open Echo/ }));
    const start = await screen.findByRole('dialog');
    expect(
      within(start).getByText('dnb connect echo --local-port 18443 --url https://dnb.example'),
    ).toBeInTheDocument();
    expect(within(start).queryByText('K7QMD-2XWFA')).toBeNull(); // nothing to redeem yet
    expect(m.find('POST', '/api/portal/apps/app_echo/access')[0]?.body).toEqual({ action: 'connect' });
    unmount();
    const asked = m.find('POST', '/api/portal/apps/app_echo/access').length;
    const second = renderWithProviders(<App />, { route: `/portal?launch=echo&connect=${challenge}` }); // the link dnb printed
    // First the question: someone may have sent this link (they would get the code). No code until the person says so.
    const confirm = await screen.findByRole('dialog');
    expect(within(confirm).getByText(/Continue only if you just ran/)).toBeInTheDocument();
    await u.click(within(confirm).getByRole('button', { name: 'Cancel' }));
    expect(m.find('POST', '/api/portal/apps/app_echo/access')).toHaveLength(asked);
    second.unmount();
    renderWithProviders(<App />, { route: `/portal?launch=echo&connect=${challenge}` });
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'I just ran dnb connect' }));
    const code = await screen.findByRole('dialog');
    expect(await within(code).findByText('K7QMD-2XWFA')).toBeInTheDocument();
    expect(within(code).getByText(/Only into the dnb you started yourself/)).toBeInTheDocument();
    expect(m.find('POST', '/api/portal/apps/app_echo/access').at(-1)?.body).toEqual({
      action: 'connect',
      connect: challenge,
    });
  });
});

describe('is it down, or am I blocked?', () => {
  it('says that the app is the problem, not the person', async () => {
    const one = (id: string, o: object) => ({
      id,
      name: id,
      description: '',
      icon: '',
      appType: 'web',
      sensitivity: 'low',
      environment: 'production',
      alias: id,
      entitled: true,
      status: 'available',
      decision: { reasons: [] },
      ...o,
    });
    mockFetch([
      { path: '/api/auth/session', handler: () => session() },
      {
        path: '/api/portal/apps',
        handler: () => ({
          items: [
            one('fine', { health: 'up' }),
            one('dead', { health: 'unreachable' }),
            one('cut', { status: 'unavailable', health: 'connector_offline', decision: { reasons: ['no connector'] } }),
          ],
        }),
      },
      { path: '/api/portal/sessions', handler: () => ({ items: [] }) },
      {
        path: '/api/portal/me',
        handler: () => ({
          user: { id: 'u', email: 'bob@example.test', displayName: 'Bob', groups: [], authStrength: 'mfa' },
          device: null,
          requiredActions: [],
          demoCountry: null,
        }),
      },
      { path: '/api/portal/requests', handler: () => ({ items: [] }) },
    ]);
    renderWithProviders(<App />, { route: '/portal' });
    expect(await screen.findByRole('button', { name: 'Open dead — Not answering' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Open fine — Available' })).toBeInTheDocument();
    expect(screen.getByText(/The app is not answering/)).toBeInTheDocument();
    expect(screen.getByText(/network is down/)).toBeInTheDocument();
    expect(screen.queryByText('no connector')).toBeNull();
  });
});
