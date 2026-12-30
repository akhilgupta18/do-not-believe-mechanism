import { expect, test, type Browser, type BrowserContextOptions, type Page } from '@playwright/test';
import { memoryKeys } from '../helpers/certify.ts';
import { login, PASSWORD } from '../helpers/e2e.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { FakeWebhook } from '../helpers/webhook.ts';
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { createServer as createHttps } from 'node:https';
import { request as httpRequest, type IncomingMessage, type ServerResponse } from 'node:http';
import type { TLSSocket } from 'node:tls';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';

const shot = (page: Page, name: string) =>
  page.screenshot({ path: `test-results/screens/${name}.png`, fullPage: true });

/** Sign each demo user in once per run and reuse the session (TOTP codes are single-use). */
const sessions = new Map<string, BrowserContextOptions['storageState']>();
async function as(browser: Browser, user: string): Promise<Page> {
  const ctx = await browser.newContext({ storageState: sessions.get(user) });
  const page = await ctx.newPage();
  if (!sessions.has(user)) {
    await login(page, user);
    sessions.set(user, await ctx.storageState());
  }
  return page;
}

async function useDemoDevice(page: Page) {
  await page.goto('/portal/device');
  await page.getByRole('button', { name: 'Use this demo device' }).first().click();
  await expect(page.getByText('Device not registered')).toHaveCount(0);
}

test.describe.configure({ mode: 'serial' });

test('admin signs in with MFA and sees the overview dashboard', async ({ browser }) => {
  const page = await as(browser, 'admin');
  const errors: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text());
  });
  await page.goto('/admin'); // again, with somebody listening from the first request
  await expect(page).toHaveURL(/\/admin/);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByText(/active sessions/i).first()).toBeVisible();
  await shot(page, '01-admin-overview');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('every admin section renders without errors or blank pages', async ({ browser }) => {
  const page = await as(browser, 'admin');
  const errors: string[] = [];
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(`${page.url()}: ${m.text()}`);
  });
  page.on('pageerror', (e) => errors.push(`${page.url()}: ${e.message}`));
  const sections = [
    '',
    'onboarding',
    'users',
    'groups',
    'devices',
    'apps',
    'apps/new',
    'connectors',
    'policies',
    'policies/new',
    'access-requests',
    'agents',
    'security',
    'sessions',
    'audit',
    'risk',
    'recordings',
    'access-reviews',
    'guests',
    'approvals',
    'identity-providers',
    'identity-providers/new',
    'settings',
  ];
  for (const s of sections) {
    await page.goto(`/admin/${s}`);
    await expect(page.getByRole('heading', { level: 1 }), s).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect((await page.locator('main').innerText()).trim().length, `${s} has content`).toBeGreaterThan(40);
    await shot(page, `02-admin-${s.replace('/', '-') || 'overview'}`);
  }
  expect(errors, errors.join('\n')).toEqual([]);
});

test('allowed user launches a private app on its own origin through the connector', async ({ browser }) => {
  const page = await as(browser, 'alice');
  await useDemoDevice(page);
  await page.goto('/portal');
  await shot(page, '03-portal-alice');
  await page.getByRole('button', { name: /^Open GitLab/ }).click();
  await page.waitForURL(/^http:\/\/gitlab\.apps\.localhost:8080\//);
  await expect(page.getByText('GitLab (simulated)')).toBeVisible();
  await expect(page.getByText('alice@demo.dnb.local')).toBeVisible();
  await expect(page.getByText('Engineering')).toBeVisible();
  await shot(page, '04-gitlab-app-origin');
  // The app origin can neither read nor receive console cookies (dnb_csrf is script-readable on the
  // console, so it would show up in document.cookie if the origins were shared).
  expect(await page.evaluate(() => document.cookie)).toBe('');
  const [req] = await Promise.all([
    page.waitForRequest((r) => r.url().startsWith('http://gitlab.apps.localhost:8080/')),
    page.reload(),
  ]);
  const cookieHeader = (await req.allHeaders()).cookie ?? '';
  expect(cookieHeader).toMatch(/^dnb_app=/);
  expect(cookieHeader).not.toMatch(/dnb_session|dnb_csrf|dnb_device/);
});

test("an app's own single sign-on answer, posted by the provider's site, reaches the app", async ({ browser }) => {
  const provider = 'http://login.idp.example';
  const send = async (page: Page, path: string) => {
    await page.route(`${provider}/**`, (r) =>
      r.fulfill({
        contentType: 'text/html',
        body: `<form method="post" action="http://gitlab.apps.localhost:8080${path}"><input type="hidden" name="SAMLResponse" value="PHNhbWw+"></form><script>document.forms[0].submit()</script>`,
      }),
    );
    await page.goto(`${provider}/`);
  };
  const alice = await as(browser, 'alice');
  await useDemoDevice(alice);
  await alice.goto('/portal');
  await alice.getByRole('button', { name: /^Open GitLab/ }).click();
  await expect(alice.getByText('GitLab (simulated)')).toBeVisible();
  await send(alice, '/saml/acs'); // not set up yet: no cookies come along, and the answer is lost on the way
  await expect(alice.getByText('GET /saml/acs', { exact: true })).toBeVisible();

  const admin = await as(browser, 'admin');
  await admin.goto('/admin/apps');
  await admin
    .getByRole('link', { name: /GitLab/ })
    .first()
    .click();
  await admin.getByRole('button', { name: 'Edit', exact: true }).click();
  await admin.getByLabel('Sign-in addresses').fill('/saml/acs');
  await shot(admin, '05-sign-in-addresses');
  await admin.getByRole('button', { name: 'Save changes' }).click();
  await expect(admin.getByText('GitLab updated')).toBeVisible();

  await send(alice, '/saml/acs');
  await expect(alice.getByText('POST /saml/acs', { exact: true })).toBeVisible();
  await expect(alice.getByText('alice@demo.dnb.local')).toBeVisible();
  await send(alice, '/other');
  await expect(alice.getByText('GET /other', { exact: true })).toBeVisible(); // it arrived, but not as what was sent
  await expect(alice.getByText('POST /other', { exact: true })).toHaveCount(0);
});

test('blocked user sees plain-language reasons and how to fix them', async ({ browser }) => {
  const page = await as(browser, 'bob');
  await useDemoDevice(page);
  await page.goto('/portal');
  await page.getByRole('button', { name: /^Open Payroll/ }).click();
  await expect(page.getByText(/disk encryption/i).first()).toBeVisible();
  await expect(page.getByText(/security key or passkey/i).first()).toBeVisible();
  await shot(page, '05-portal-bob-denied');
});

test('policy builder translates plain English into structured rules', async ({ browser }) => {
  const page = await as(browser, 'admin');
  await page.goto('/admin/policies/new');
  await page
    .getByLabel('Policy in plain English')
    .fill('Allow Finance to access Grafana from registered devices with MFA');
  await page.getByRole('button', { name: 'Translate' }).click();
  await expect(page.getByLabel('Understood')).toContainText('Finance');
  await shot(page, '06-policy-builder');
});

test('audit log verifies its hash chain', async ({ browser }) => {
  const page = await as(browser, 'admin');
  await page.goto('/admin/audit');
  await expect(page.getByLabel('Audit events', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Verify integrity' }).click();
  await expect(page.getByText(/intact|verified|integrity ok|no tampering/i).first()).toBeVisible();
  await shot(page, '07-audit');
});

test('admin edits an app and renames a user after creation', async ({ browser }) => {
  const page = await as(browser, 'admin');
  await page.goto('/admin/apps/app_wiki');
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Description').fill('Runbooks and on-call handbook');
  await shot(page, '09-edit-app');
  await dialog.getByRole('button', { name: 'Save changes' }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText('Runbooks and on-call handbook').first()).toBeVisible();

  await page.goto('/admin/users/usr_dave');
  await page.getByRole('button', { name: 'Rename' }).click();
  await page.getByRole('dialog').getByLabel('Display name').fill('Dave Q. Auditor');
  await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toContainText('Dave Q. Auditor');
});

test('passkey: add one, sign in passwordlessly, and reach an app that needs phishing-resistant sign-in', async ({
  browser,
}) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  // Chromium's built-in virtual authenticator (platform authenticator with user verification).
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  await login(page, 'carol');
  await page.goto('/portal/security');
  await expect(page.getByText('No passkeys yet')).toBeVisible();
  await page.getByLabel('Passkey name').fill('Carol laptop');
  await page.getByRole('button', { name: 'Add a passkey' }).click();
  await expect(page.getByText('Carol laptop', { exact: true })).toBeVisible();
  await shot(page, '10-passkeys');

  // Sign out, then sign back in with the passkey only (no email, no password, no TOTP).
  await page.context().clearCookies();
  await page.goto('/login');
  await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
  await page.waitForURL(/\/(admin|portal)/);
  const session = await page.evaluate(async () => (await (await fetch('/api/auth/session')).json()).user);
  expect(session).toMatchObject({ email: 'carol@demo.dnb.local', authStrength: 'phishing_resistant' });

  // SSH Bastion requires phishing-resistant MFA + a healthy managed device.
  await page.goto('/portal/device');
  await page.getByRole('button', { name: 'Use this demo device' }).first().click();
  await expect(page.getByText('Device not registered')).toHaveCount(0);
  await page.goto('/portal');
  await page.getByRole('button', { name: /^Open SSH Bastion/ }).click();
  await expect(page.getByText(/dnb connect bastion/)).toBeVisible();
  await ctx.close();
});

test('SSH in the browser: a terminal without a client, watched live by an administrator, who ends it', async ({
  browser,
}) => {
  test.skip(!existsSync('/usr/sbin/sshd'), 'needs sshd');
  test.setTimeout(120_000);
  const dir = mkdtempSync(join(tmpdir(), 'dnb-e2e-sshd-'));
  const me = userInfo().username;
  const port = 2598;
  execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', join(dir, 'host')]);
  const admin = await as(browser, 'admin');
  await admin.goto('/admin');
  const call = (method: string, url: string, body?: object) =>
    admin.evaluate(
      async ([m, u, b]) => {
        const csrf = /dnb_csrf=([^;]+)/.exec(document.cookie)?.[1] ?? '';
        const r = await fetch(u!, {
          method: m!,
          headers: { 'x-csrf-token': csrf, ...(b ? { 'content-type': 'application/json' } : {}) },
          ...(b ? { body: b } : {}),
        });
        return { status: r.status, body: (await r.json()) as Record<string, string> };
      },
      [method, url, body ? JSON.stringify(body) : ''] as const,
    );
  const app = await call('POST', '/api/apps', {
    name: 'Build server',
    appType: 'ssh',
    internalHost: '127.0.0.1',
    internalPort: port,
    publicAlias: 'build',
    sensitivity: 'low',
    connectorGroupId: 'cg_hq',
  });
  expect(app.status, JSON.stringify(app.body)).toBe(201);
  const id = app.body.id!;
  await call('POST', `/api/apps/${id}/publish`);
  expect(
    (
      await call('POST', '/api/policies', {
        name: 'Engineering to build',
        effect: 'allow',
        subjects: { groups: ['grp_engineering'] },
        targets: { applications: [id] },
        conditions: { minAuthStrength: 'mfa' },
      })
    ).status,
  ).toBe(201);
  const hostKey = execFileSync('ssh-keygen', ['-l', '-f', join(dir, 'host.pub')], { encoding: 'utf8' }).split(' ')[1]!;
  const saved = await call('PUT', `/api/apps/${id}/sign-in`, { kind: 'ssh', logins: [me], hostKey });
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  writeFileSync(join(dir, 'ca.pub'), `${saved.body.caKey}\n`);
  writeFileSync(
    join(dir, 'config'),
    [
      `Port ${port}`,
      'ListenAddress 127.0.0.1',
      `HostKey ${dir}/host`,
      `TrustedUserCAKeys ${dir}/ca.pub`,
      'AuthorizedKeysFile none',
      'PasswordAuthentication no',
      'KbdInteractiveAuthentication no',
      'UsePAM no',
      'PidFile none',
      'StrictModes no',
      '',
    ].join('\n'),
  );
  const sshd = spawn('/usr/sbin/sshd', ['-D', '-e', '-f', join(dir, 'config')], { stdio: 'ignore' });
  try {
    // The connector hears about the new app with its next sign of life.
    await expect
      .poll(async () => (await call('POST', `/api/apps/${id}/sign-in/test`)).body.message, {
        timeout: 45_000,
        intervals: [2000],
      })
      .toContain('DNB can sign in');
    const page = await as(browser, 'alice');
    const errors: string[] = [];
    page.on('pageerror', (e) => errors.push(e.message));
    page.on('console', (m) => {
      if (m.type() === 'error') errors.push(m.text());
    });
    await useDemoDevice(page);
    await page.goto('/portal');
    await page.getByRole('button', { name: /^Open Build server/ }).click();
    await page.getByRole('link', { name: 'Open in the browser' }).click();
    await page.getByRole('button', { name: 'Connect' }).click();
    await expect(page.getByText('Connected', { exact: true })).toBeVisible();
    await page.keyboard.type('echo browser-$((40+2)); stty size\n');
    const screen = page.locator('.xterm-rows');
    await expect(screen).toContainText('browser-42');
    const [rows, cols] = /(\d+) (\d+)/
      .exec((await screen.innerText()).split('browser-42').at(-1)!)!
      .slice(1)
      .map(Number);
    expect(cols).not.toBe(80);
    expect(cols).toBeGreaterThan(60);
    expect(rows).toBeGreaterThan(15);
    await shot(page, 'ssh-in-the-browser');
    await admin.goto('/admin/recordings');
    await admin
      .getByRole('link', { name: /^Watch alice/ })
      .first()
      .click();
    await expect(admin.getByText('Live', { exact: true })).toBeVisible();
    await expect(admin.locator('.xterm-rows')).toContainText('browser-42');
    await page.keyboard.type('echo later-$((1+1))\n');
    await expect(admin.locator('.xterm-rows')).toContainText('later-2');
    await shot(admin, 'watch-live');
    await admin.getByRole('button', { name: 'End session' }).click();
    await admin.getByRole('dialog').getByRole('button', { name: 'End session' }).click();
    await expect(page.getByText(/ended by an administrator/)).toBeVisible();
    await expect(admin.getByText('Live', { exact: true })).toHaveCount(0);
    expect(errors, errors.join('\n')).toEqual([]);
  } finally {
    sshd.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('native TCP: run dnb connect, open its link, type the code, and talk to a private TCP service', async ({
  browser,
}) => {
  const page = await as(browser, 'alice');
  await useDemoDevice(page);
  await page.goto('/portal');
  await page.getByRole('button', { name: /^Open Lab echo service/ }).click();
  const dialog = page.getByRole('dialog');
  const command = (
    await dialog.locator('pre, code').filter({ hasText: 'dnb connect echo' }).first().innerText()
  ).trim();
  await shot(page, '11-dnb-connect-dialog');
  await dialog.getByRole('button', { name: 'Done' }).click();
  const args = command.split(/\s+/).slice(1); // drop "dnb"
  const port = Number(args[args.indexOf('--local-port') + 1]);
  // Run the real CLI exactly as a person would: it prints a link, and waits for the code.
  // detached → own process group, so cleanup also stops the tsx child that npx starts.
  const cli = spawn('npx', ['tsx', 'apps/cli/src/cli.ts', ...args], {
    stdio: ['pipe', 'pipe', 'pipe'],
    detached: true,
  });
  try {
    let cliOut = '';
    cli.stderr.on('data', (d) => {
      cliOut += d;
    });
    const link = await new Promise<string>((resolve, reject) => {
      const t = setInterval(() => {
        const m = /(https?:\/\/\S+\/portal\?launch=echo&connect=[\w-]{43})/.exec(cliOut);
        if (m) {
          clearInterval(t);
          resolve(m[1]!);
        }
      }, 100);
      cli.on('exit', (c) => {
        clearInterval(t);
        reject(new Error(`dnb exited ${c}: ${cliOut}`));
      });
      setTimeout(() => {
        clearInterval(t);
        reject(new Error(`dnb printed no link: ${cliOut}`));
      }, 20_000);
    });
    await page.goto(new URL(link).pathname + new URL(link).search); // the same browser, signed in
    await page.getByRole('dialog').getByRole('button', { name: 'I just ran dnb connect' }).click(); // the portal asks first
    const code = (
      await page
        .getByRole('dialog')
        .locator('pre, code')
        .filter({ hasText: /^[A-Z2-7]{5}-[A-Z2-7]{5}$/ })
        .first()
        .innerText()
    ).trim();
    await expect(page.getByRole('dialog').getByText(/expires in 4:5\d|expires in 5:00/)).toBeVisible();
    cli.stdin.write(`${code}\n`);
    await new Promise<void>((resolve, reject) => {
      let out = '';
      cli.stdout.on('data', (d) => {
        out += d;
        if (out.includes('is available on 127.0.0.1')) resolve();
      });
      cli.on('exit', (c) => reject(new Error(`dnb exited ${c}: ${out} ${cliOut}`)));
      setTimeout(() => reject(new Error(`dnb did not start: ${out} ${cliOut}`)), 20_000);
    });
    const reply = await new Promise<string>((resolve, reject) => {
      const s = connect(port, '127.0.0.1');
      let got = '';
      s.on('data', (d) => {
        got += d;
        if (got.includes('Type a line')) s.write('hello do-not-believe\n');
        if (got.includes('echo: hello do-not-believe')) {
          s.end();
          resolve(got);
        }
      });
      s.on('error', reject);
      setTimeout(async () => {
        // Diagnostics: does the private service answer directly (bypassing the tunnel)?
        const direct = await new Promise<string>((res) => {
          const d = connect(9122, '127.0.0.1');
          let t = '';
          d.on('data', (x) => {
            t += x;
            d.end();
            res(t.slice(0, 60));
          });
          d.on('error', (e) => res(`direct error: ${e.message}`));
          setTimeout(() => res(`direct: no data (${t.length})`), 2000);
        });
        reject(
          new Error(
            `no echo: got=${JSON.stringify(got)} cli=${JSON.stringify(cliOut)} direct=${JSON.stringify(direct)}`,
          ),
        );
      }, 10_000);
    });
    expect(reply).toContain('Connected to the Lab echo service');
    expect(reply).toContain('echo: hello do-not-believe');
  } finally {
    try {
      process.kill(-cli.pid!, 'SIGTERM');
    } catch {
      /* already gone */
    }
  }
});

test('AI agents: admin creates an agent (secret shown once) and grants an API surface; a user delegates and revokes', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  await admin.goto('/admin/agents');
  await admin.getByRole('button', { name: 'New agent' }).click();
  await admin.getByLabel('Name').fill('Support copilot');
  await admin.getByRole('button', { name: 'Create agent' }).click();
  await expect(admin.getByText('Store this client secret now')).toBeVisible();
  await expect(admin.getByText(/^zas_/)).toBeVisible();
  await admin.getByRole('button', { name: 'I have stored it' }).click();
  await admin.getByRole('link', { name: 'Support copilot' }).click();
  await admin.getByRole('button', { name: 'Give access' }).click();
  await admin.getByRole('checkbox', { name: /^GitLab/ }).check();
  await admin.getByLabel('Allowed path prefixes').fill('/api/v4/merge_requests');
  await admin.getByText('Only on behalf of a user').click();
  await admin.getByRole('button', { name: 'Create rule' }).click();
  await expect(
    admin.getByText(
      /Allow agent Support copilot to access GitLab using GET on \/api\/v4\/merge_requests.*only on behalf of a user who delegated access/,
    ),
  ).toBeVisible();
  await shot(admin, 'agent-detail');

  const alice = await as(browser, 'alice');
  await alice.goto('/portal/agents');
  await alice.getByLabel('Agent').selectOption({ label: 'Support copilot' });
  await alice.getByRole('checkbox', { name: /^GitLab/ }).check();
  await alice.getByRole('button', { name: 'Grant' }).click();
  await expect(alice.getByText('Delegation id (give this to the agent)')).toBeVisible();
  await expect(alice.getByRole('listitem').filter({ hasText: 'Support copilot' })).toContainText('GitLab');
  await shot(alice, 'portal-agents');
  await alice.getByRole('button', { name: 'Revoke' }).first().click();
  await alice.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click(); // confirm
  await expect(alice.getByRole('dialog')).toHaveCount(0);
  // The list reloads after the revocation: check the delegation's own row, allowing for the reload.
  await expect(alice.getByRole('listitem').filter({ hasText: 'Support copilot' }).first()).toContainText('revoked', {
    timeout: 15_000,
  });
});

test('login page offers demo accounts and is usable on a phone', async ({ browser }) => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true });
  const page = await ctx.newPage();
  await page.goto('/login');
  await expect(page.getByLabel('Work email')).toBeVisible();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(0);
  await shot(page, '08-login-mobile');
  await ctx.close();
});

test('nothing is wider than a phone, in the portal and in the console', async ({ browser }) => {
  const admin = await as(browser, 'admin');
  await admin.setViewportSize({ width: 360, height: 780 });
  const wide: string[] = [];
  for (const path of [
    '/portal',
    '/portal/device',
    '/portal/security',
    '/portal/agents',
    '/admin',
    '/admin/apps',
    '/admin/connectors',
    '/admin/policies',
    '/admin/sessions',
    '/admin/users',
    '/admin/devices',
    '/admin/agents',
    '/admin/audit',
    '/admin/settings',
  ]) {
    await admin.goto(path);
    await admin.waitForLoadState('networkidle');
    const over = await admin.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    if (over > 0)
      wide.push(
        `${path} +${over}: ${await admin.evaluate(() =>
          [...document.querySelectorAll('main *, header *')]
            .filter(
              (e) =>
                e.getBoundingClientRect().right > document.documentElement.clientWidth + 1 &&
                !e.closest('.overflow-x-auto'),
            )
            .slice(0, 4)
            .map((e) => `${e.tagName}.${String(e.getAttribute('class')).slice(0, 70)}`)
            .join(' | '),
        )}`,
      );
  }
  expect(wide).toEqual([]);
});

test('browser ↔ device proof: Chromium presenting the device certificate gets in; a copied device cookie without the key does not', async ({
  browser,
}) => {
  // A TLS front end playing the ingress: it checks the client certificate and forwards it in x-client-cert (any
  // client-supplied value is overwritten). For the browser without the key, one that asks for no certificate takes its place.
  const dir = mkdtempSync(join(tmpdir(), 'dnb-mtls-'));
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-keyout',
      join(dir, 'tls.key'),
      '-out',
      join(dir, 'tls.crt'),
      '-days',
      '1',
      '-subj',
      '/CN=*.apps.localhost',
    ],
    { stdio: 'ignore' },
  );
  const own = { key: readFileSync(join(dir, 'tls.key')), cert: readFileSync(join(dir, 'tls.crt')) };
  const forward = (req: IncomingMessage, res: ServerResponse) => {
    const peer = (req.socket as TLSSocket).getPeerCertificate();
    const headers = { ...req.headers };
    delete headers['x-client-cert'];
    if (peer?.raw)
      headers['x-client-cert'] = encodeURIComponent(
        `-----BEGIN CERTIFICATE-----\n${peer.raw
          .toString('base64')
          .match(/.{1,64}/g)!
          .join('\n')}\n-----END CERTIFICATE-----\n`,
      );
    const up = httpRequest({ host: '127.0.0.1', port: 8080, method: req.method, path: req.url, headers }, (r) => {
      res.writeHead(r.statusCode ?? 502, r.headers);
      r.pipe(res);
    });
    up.on('error', () => {
      res.writeHead(502);
      res.end();
    });
    req.pipe(up);
  };
  let front: ReturnType<typeof createHttps> | undefined;
  const close = () =>
    new Promise<void>((r) => {
      if (!front) {
        r();
        return;
      }
      front.close(() => r());
      front.closeAllConnections();
      front = undefined;
    });
  const serve = async (o: { ca?: string }) => {
    await close();
    front = createHttps({ ...own, ...(o.ca ? { ca: o.ca, requestCert: true } : {}) }, forward);
    await new Promise<void>((r) => {
      front!.listen(8443, '::', () => r());
    });
  };
  const appTls = 'https://grafana.apps.localhost:8443';
  try {
    // 1. The device agent starts (key and secret generated locally) and prints a link; Alice opens it in the portal,
    //    which shows the code for that agent; the agent enrolls with it.
    const alice = await as(browser, 'alice');
    await alice.goto('/portal/device');
    await expect(alice.getByText(/dnb-agent enroll --url/).first()).toBeVisible();
    let forBrowsers: { certPem: string; keyName: string } | undefined;
    const theirs = memoryKeys();
    const agent = new DeviceAgent({
      stateDir: join(dir, 'agent'),
      log: () => undefined,
      browserStore: {
        makeKey: theirs.makeKey,
        install: (i) => {
          forBrowsers = i;
          return [{ store: 'x', ok: true }];
        },
        remove: () => [],
      },
      collect: async () => ({
        osType: 'macos',
        osVersion: '26.1',
        diskEncrypted: true,
        edrRunning: true,
        firewallEnabled: true,
        hostname: 'e2e-mbp',
        evidence: {},
      }),
    });
    const link = new URL(await agent.beginEnroll('http://localhost:8080'));
    await alice.goto(link.pathname + link.search);
    const code = (
      await alice
        .locator('pre, code')
        .filter({ hasText: /^[A-Z2-7]{5}-[A-Z2-7]{5}$/ })
        .first()
        .innerText()
    ).trim();
    const enrolled = await agent.enroll('http://localhost:8080', code, 'E2E MacBook');
    writeFileSync(join(dir, 'device.crt'), forBrowsers!.certPem);
    writeFileSync(join(dir, 'device.key'), theirs.keys.get(forBrowsers!.keyName)!);
    await expect(alice.getByText('Device enrolled').first()).toBeVisible();
    // As the guide sets it up: the ingress accepts certificates of this organization's own authority.
    const ca = await (await as(browser, 'admin')).request.get('/api/devices/ca.pem');
    expect(ca.ok()).toBe(true);
    await serve({ ca: await ca.text() });

    // 2. The browser that HOLDS the device key (Chromium presents it via mTLS) opens the claim link.
    const ctxA = await browser.newContext({
      storageState: await alice.context().storageState(),
      ignoreHTTPSErrors: true,
      clientCertificates: [{ origin: appTls, certPath: join(dir, 'device.crt'), keyPath: join(dir, 'device.key') }],
    });
    const a = await ctxA.newPage();
    await a.goto(enrolled.claimUrl!);
    await expect(a.getByText('This browser now belongs to "E2E MacBook"')).toBeVisible();

    // 3. Admin attests "managed" and turns on "require browsers to present the device certificate".
    const admin = await as(browser, 'admin');
    await admin.goto(`/admin/devices/${enrolled.deviceId}`);
    await admin.getByRole('switch', { name: 'Managed by IT' }).click();
    await expect(admin.getByRole('switch', { name: 'Managed by IT' })).toHaveAttribute('aria-checked', 'true');
    await admin.goto('/admin/settings');
    await admin.getByLabel('Require browsers to present the device certificate').check();
    await admin.getByRole('button', { name: /Review & save/ }).click();
    await admin.getByRole('button', { name: /^Apply/ }).click();
    await expect(admin.getByText(/Settings saved|saved/i).first()).toBeVisible();

    // 4. Launch Grafana from the portal: the plain-http hop has no certificate → refused…
    await a.goto('/portal');
    await a.getByRole('button', { name: /^Open Grafana/ }).click();
    await expect(a.getByRole('heading', { name: 'Grafana needs your device' })).toBeVisible();
    // …through the mTLS front end, Chromium presents the device certificate → the private app loads.
    await a.goto(`${appTls}/`);
    await expect(a.getByText('You reached this private application through the Do Not Believe broker')).toBeVisible();
    await shot(a, 'browser-cert-allowed');

    // 5. Same device cookie copied into another browser WITHOUT the key: refused.
    const ctxB = await browser.newContext({ storageState: await ctxA.storageState(), ignoreHTTPSErrors: true });
    await serve({});
    const b = await ctxB.newPage();
    await b.goto(`${appTls}/`);
    await expect(b.getByRole('heading', { name: 'Grafana needs your device' })).toBeVisible();
    await shot(b, 'browser-cert-refused');
    await ctxA.close();
    await ctxB.close();

    // Restore the tenant setting for any later runs.
    await admin.goto('/admin/settings');
    await admin.getByLabel('Require browsers to present the device certificate').uncheck();
    await admin.getByRole('button', { name: /Review & save/ }).click();
    await admin.getByRole('button', { name: /^Apply/ }).click();
  } finally {
    rmSync(dir, { recursive: true, force: true }); // holds private keys
    await close();
  }
});

test('authenticator app: a user sets it up from Security (QR + key), and the next sign-in asks for the code', async ({
  browser,
}) => {
  const { totp } = await import('../../apps/api/src/lib/crypto.ts');
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await login(page, 'bob'); // seeded without MFA
  await page.goto('/portal/security');
  // A password alone is not enough to enroll a first authenticator (R16): Bob is told to ask IT.
  await expect(page.getByText('Ask IT for a setup link', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Set up authenticator app' })).toHaveCount(0);
  // IT issues a one-time link from Bob's user page, after checking it's really Bob (four eyes):
  // Ada starts the check, Dave (made a security admin for this) confirms it from the Users page.
  const admin = await as(browser, 'admin');
  await admin.goto('/admin/users/usr_dave');
  await admin.getByRole('checkbox', { name: /Security admin/ }).check();
  await admin.getByRole('button', { name: 'Save roles' }).click();
  await expect(admin.getByText('Roles updated')).toBeVisible();
  await admin.goto('/admin/users/usr_bob');
  await admin.getByRole('button', { name: 'MFA setup link' }).click();
  await admin.getByRole('radio', { name: /second administrator/ }).check();
  await admin.getByLabel(/How did you check/).fill('Bob came to the IT desk with his badge');
  await admin.getByRole('button', { name: 'Start the check' }).click();
  await expect(admin.getByText(/Waiting for another administrator/)).toBeVisible();
  await shot(admin, 'identity-check-waiting');
  const dave = await as(browser, 'dave');
  await dave.goto('/admin/users');
  await expect(dave.getByText(/Bob came to the IT desk with his badge/)).toBeVisible();
  await shot(dave, 'identity-check-confirm');
  await dave.getByRole('button', { name: 'Confirm' }).click();
  const link = (
    await admin
      .getByText(/#mfa-setup=dnbms_/)
      .first()
      .innerText({ timeout: 15_000 })
  ).trim();
  await shot(admin, 'mfa-setup-link');
  // Bob opens it (the token is in the fragment, captured before any redirect and removed from the URL).
  await page.goto(link);
  await expect(page).not.toHaveURL(/mfa-setup/);
  await page.getByRole('button', { name: 'Set up authenticator app' }).click();
  await expect(page.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
  const secret = (await page.getByTestId('totp-secret').innerText()).replace(/\s/g, '');
  expect(secret).toMatch(/^[A-Z2-7]{32}$/);
  await page.getByLabel('Code from the app').fill('000000');
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByText(/not valid/)).toBeVisible();
  await page.getByLabel('Code from the app').fill(totp(secret));
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByText('Authenticator app is set up')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Remove' }).last()).toBeVisible();
  await shot(page, 'authenticator-setup');
  // A fresh sign-in now stops at the code step.
  const p2 = await (await browser.newContext()).newPage();
  await p2.goto('/login');
  await p2.getByLabel('Work email').fill('bob@demo.dnb.local');
  await p2.getByLabel('Password').fill(PASSWORD);
  await p2.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(p2.getByLabel('Authentication code')).toBeVisible();
  await ctx.close();
});

test('settings: claim an email domain and see the exact DNS record to publish', async ({ browser }) => {
  const page = await as(browser, 'admin');
  await page.goto('/admin/settings');
  await expect(page.getByRole('heading', { name: 'Email domains' })).toBeVisible();
  await page.getByLabel('Domain').fill('e2e-example.test');
  await page.getByRole('button', { name: 'Add domain' }).click();
  const row = page.getByTestId('domain-e2e-example.test');
  await expect(row.getByText('Pending DNS')).toBeVisible();
  await expect(row.getByText('_dnb-verify.e2e-example.test')).toBeVisible();
  await expect(row.getByText(/^dnb-domain-verification=/)).toBeVisible();
  await row.getByRole('button', { name: 'Verify' }).click();
  await expect(row.getByRole('alert')).toContainText('could not find the TXT record');
  await shot(page, 'settings-domains');
  await row.getByRole('button', { name: 'Remove' }).click();
  await page.getByRole('button', { name: 'Remove domain' }).click();
  await expect(page.getByTestId('domain-e2e-example.test')).toHaveCount(0);
});

test('emergency access: create a sealed account, sign in with it (everyone sees the alarm), end it, reseal', async ({
  browser,
}) => {
  const { totp } = await import('../../apps/api/src/lib/crypto.ts');
  const admin = await as(browser, 'admin');
  await admin.goto('/admin/settings');
  await expect(admin.getByRole('heading', { name: 'Emergency access' })).toBeVisible();
  await admin.getByRole('button', { name: 'New emergency account' }).click();
  await admin.getByLabel('Label').fill('E2E safe');
  await admin.getByRole('button', { name: 'Create account' }).click();
  await expect(admin.getByRole('heading', { name: 'Seal these credentials now' })).toBeVisible();
  await expect(admin.getByRole('img', { name: 'QR code for your authenticator app' })).toBeVisible();
  const read = async (label: string) => (await admin.getByLabel(label, { exact: true }).innerText()).trim();
  const creds = {
    org: await read('Organization'),
    account: await read('Emergency account'),
    password: await read('Emergency password'),
    secret: await read('Authenticator secret'),
  };
  expect(creds.account).toMatch(/^bg-[a-z2-7]{8}$/);
  await shot(admin, 'emergency-credentials');
  const sheet = (await admin.pdf()).toString('latin1');
  expect(sheet.match(/\/Type\s*\/Page\b/g)).toHaveLength(1); // one envelope, one sheet
  await admin.getByRole('button', { name: "I've sealed them" }).click();
  await expect(admin.getByText('Sealed', { exact: true })).toBeVisible();

  // Single sign-on is "down": someone opens the envelope and uses the link on the sign-in page.
  const ctx = await browser.newContext();
  const em = await ctx.newPage();
  await em.goto('/login');
  await em.getByRole('link', { name: 'Emergency sign-in' }).click();
  await expect(em.getByText('This raises an alert')).toBeVisible();
  await em.getByLabel('Organization').fill(creds.org);
  await em.getByLabel('Emergency account').fill(creds.account);
  await em.getByLabel('Emergency password').fill(creds.password);
  await em.getByLabel('Authentication code').fill(totp(creds.secret));
  await em.getByRole('button', { name: 'Sign in with emergency access' }).click();
  await em.waitForURL(/\/admin/);
  await expect(em.getByText('You are signed in with an emergency account')).toBeVisible();
  await shot(em, 'emergency-session');

  // Every admin sees it at once, and a super admin can end it.
  await admin.goto('/admin');
  await expect(admin.getByText('Emergency access is in use')).toBeVisible();
  await expect(admin.getByText(/E2E safe/).first()).toBeVisible();
  await shot(admin, 'emergency-alarm');
  await admin.getByRole('button', { name: 'End it now' }).click();
  await expect(admin.getByText('An emergency account was used and needs new credentials')).toBeVisible();
  await em.goto('/admin');
  await em.waitForURL(/\/login/);

  // Reseal from Settings: new credentials, the warning goes away; then clean up.
  await admin.getByRole('link', { name: /Reseal it in Settings/ }).click();
  await admin.getByRole('button', { name: 'Reseal' }).click();
  await admin.getByRole('button', { name: 'Issue new credentials' }).click();
  await expect(admin.getByRole('heading', { name: 'Seal these credentials now' })).toBeVisible();
  expect(await read('Emergency password')).not.toBe(creds.password);
  await admin.getByRole('button', { name: "I've sealed them" }).click();
  await expect(admin.getByText('An emergency account was used and needs new credentials')).toHaveCount(0);
  await admin.getByRole('button', { name: 'Delete' }).click();
  await admin.getByRole('button', { name: 'Delete account' }).click();
  await expect(admin.getByText('No emergency accounts')).toBeVisible();
  await ctx.close();
});

test('emergency mode: mark an app eligible, turn it on during an outage (everyone sees it), end it', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  await admin.goto('/admin/apps/app_payroll');
  await expect(admin.getByRole('heading', { name: 'Emergency mode' })).toBeVisible();
  const eligible = admin.getByRole('switch', { name: /Eligible for emergency mode/ });
  await expect(eligible).not.toBeChecked();
  await eligible.click();
  await expect(eligible).toBeChecked();

  await admin.getByRole('button', { name: 'Turn on emergency mode' }).click();
  await admin.getByLabel(/What is down/).fill('EDR vendor outage, device posture unknown');
  await admin.getByLabel('For how long').selectOption('60');
  await admin.getByRole('button', { name: 'Turn on', exact: true }).click();
  await expect(admin.getByText('Emergency mode is on', { exact: true })).toBeVisible();
  // The banner on every admin page, at once.
  await expect(admin.getByText('An app is in emergency mode')).toBeVisible();
  await shot(admin, 'emergency-mode-on');
  await admin.goto('/admin');
  await expect(admin.getByText('An app is in emergency mode')).toBeVisible();
  await admin.getByRole('link', { name: 'Payroll' }).first().click();

  await admin.getByRole('button', { name: 'End now' }).click();
  await admin.getByRole('button', { name: 'End emergency mode' }).click();
  await expect(admin.getByText('Emergency mode is on', { exact: true })).toHaveCount(0);
  await expect(admin.getByText('An app is in emergency mode')).toHaveCount(0);
  await admin.getByRole('switch', { name: /Eligible for emergency mode/ }).click();
  await expect(admin.getByRole('switch', { name: /Eligible for emergency mode/ })).not.toBeChecked();
});

test('email, Slack and Teams: set them up, invite someone by email, and get alerts about a locked account', async ({
  browser,
}) => {
  test.setTimeout(120_000);
  const smtp = await new FakeSmtp().start(undefined, 2599);
  const chat = await new FakeWebhook().start();
  try {
    const page = await as(browser, 'admin');
    await page.goto('/admin/settings');
    const card = page.locator('#email');
    await card.getByLabel('Encryption').selectOption('none');
    await card.getByLabel(/^Server/).fill('localhost');
    await card.getByLabel(/^Port/).fill('2599');
    await card.getByLabel(/^Sender address/).fill('it@corp.test');
    await card.getByLabel(/^Sender name/).fill('Corp IT');
    await card.getByRole('button', { name: 'Save mail server' }).click();
    await card.getByRole('button', { name: 'Send test email' }).click();
    await expect(card.getByText('Test email sent')).toBeVisible();
    await expect(card.getByText('Working')).toBeVisible();
    expect(smtp.mails.map((m) => m.to)).toEqual([['admin@demo.dnb.local']]);
    await expect(page.locator('#alerts').getByText('admin@demo.dnb.local')).toBeVisible();
    await card.scrollIntoViewIfNeeded();
    await shot(page, '15-email-settings');

    for (const [kind, name, path] of [
      ['slack', '#security', '/slack'],
      ['teams', 'IT team', '/teams'],
    ] as const) {
      await page.locator('#alert-channels').getByRole('button', { name: 'Add channel' }).click();
      const add = page.getByRole('dialog');
      await add.getByLabel('Where').selectOption(kind);
      await add.getByLabel(/^Name/).fill(name);
      await add.getByLabel(/^Webhook URL/).fill(chat.url(path));
      await add.getByRole('button', { name: 'Add channel' }).click();
      await page.getByTestId(`channel-${name}`).getByRole('button', { name: 'Send test' }).click();
      await expect(page.getByTestId(`channel-${name}`).getByText('Test message sent')).toBeVisible();
    }
    expect(chat.posts.map((p) => p.path)).toEqual(['/slack', '/teams']);
    await page.locator('#alert-channels').scrollIntoViewIfNeeded();
    await shot(page, '16-alert-channels');

    await page.goto('/admin/users');
    await page.getByRole('button', { name: 'Invite user' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel(/^Email/).fill('erin@corp.test');
    await dialog.getByLabel(/^Name/).fill('Erin Example');
    await dialog.getByRole('button', { name: 'Create invitation' }).click();
    await expect(dialog.getByText('Invitation emailed to erin@corp.test')).toBeVisible();
    const link = /https?:\S+accept-invite#token=\S+/.exec(smtp.mails[1]!.text)![0];
    const erin = await (await browser.newContext()).newPage();
    await erin.goto(link);
    await erin.locator('input[type=password]').first().waitFor();
    for (const p of await erin.locator('input[type=password]').all()) await p.fill('Four-quiet-Lamps-27');
    await erin.locator('button[type=submit]').click();
    await erin.waitForURL(/\/portal/);

    const api = (await browser.newContext()).request;
    await api.get('/api/auth/session');
    for (let i = 0; i < 5; i++)
      await api.post('/api/auth/login', { data: { email: 'erin@corp.test', password: 'wrong' } });
    await expect
      .poll(() => smtp.mails.find((m) => m.subject.includes('Account locked'))?.text ?? '', { timeout: 30_000 })
      .toContain('erin@corp.test');
    await expect
      .poll(
        () =>
          chat.posts
            .filter((p) => JSON.stringify(p.body).includes('erin@corp.test'))
            .map((p) => p.path)
            .sort((a, b) => a.localeCompare(b)),
        { timeout: 30_000 },
      )
      .toEqual(['/slack', '/teams']);

    await page.goto('/admin/settings');
    await page.locator('#email').getByRole('button', { name: 'Remove' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Remove mail server' }).click();
    await expect(page.locator('#alerts').getByText('Set up email first')).toBeVisible();
    for (const name of ['#security', 'IT team']) {
      await page.getByRole('button', { name: `Remove ${name}` }).click();
      await page.getByRole('dialog').getByRole('button', { name: 'Remove channel' }).click();
      await expect(page.getByTestId(`channel-${name}`)).toHaveCount(0);
    }
  } finally {
    await smtp.stop();
    await chat.stop();
  }
});

test('access requests: the owner turns them on, a person asks with a reason, an admin approves, and he ends it early', async ({
  browser,
}) => {
  const admin = await as(browser, 'admin');
  // Finance: no policy gives him Grafana. Signed in afresh: setting up his authenticator (above) ended his earlier sessions.
  const bob = await (await browser.newContext()).newPage();
  await login(bob, 'bob');
  sessions.delete('bob');
  // Apps he can't open hide behind a switch; it is there only when there are some.
  const showAll = async () => {
    await expect(bob.getByRole('heading', { name: 'My apps' })).toBeVisible();
    const sw = bob.getByRole('switch', { name: /Show apps I can't access/ });
    if ((await sw.count()) && !(await sw.isChecked())) await sw.click();
  };
  await bob.goto('/portal');
  await showAll();
  await expect(bob.getByRole('button', { name: /^(Open|Request access to) / }).first()).toBeVisible(); // the list is there
  await expect(bob.getByRole('button', { name: /Grafana/ })).toHaveCount(0); // not even listed until requests are on
  await admin.goto('/admin/apps/app_grafana');
  await admin.getByRole('switch', { name: 'Take access requests' }).click();
  await expect(admin.getByRole('switch', { name: 'Take access requests' })).toBeChecked();

  await bob.reload();
  await showAll();
  await bob.getByRole('button', { name: /^Request access to Grafana/ }).click();
  const ask = bob.getByRole('dialog');
  await ask.getByRole('button', { name: 'Send request' }).click();
  await expect(ask).toBeVisible(); // a reason is required: nothing is sent
  await expect(bob.getByText('Your request is waiting for a decision.')).toHaveCount(0);
  await ask.getByLabel(/Why do you need it/).fill('Incident #4711: checking the payment error dashboards');
  await ask.getByRole('button', { name: 'Send request' }).click();
  await expect(bob.getByText('Your request is waiting for a decision.')).toBeVisible();
  await shot(bob, 'access-request-waiting');

  await admin.goto('/admin/access-requests');
  const row = admin.getByText('Incident #4711: checking the payment error dashboards');
  await expect(row).toBeVisible();
  await admin.getByRole('button', { name: 'Approve', exact: true }).first().click();
  const approve = admin.getByRole('dialog');
  await approve.getByLabel(/Note to the person/).fill('For the incident only');
  await approve.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(admin.getByText(/can open Grafana for/).first()).toBeVisible();
  await shot(admin, 'access-request-approved');

  await bob.reload();
  await expect(bob.getByRole('button', { name: /^Open Grafana/ })).toBeVisible();
  // He ends it himself, before it runs out: Grafana is gone from his portal again.
  await bob.getByRole('button', { name: 'End now' }).first().click();
  await bob.getByRole('dialog').getByRole('button', { name: 'End now' }).click();
  await bob.reload();
  await expect(bob.getByRole('button', { name: /^(Open|Request access to) / }).first()).toBeVisible();
  await expect(bob.getByRole('button', { name: /^Open Grafana/ })).toHaveCount(0);
  // Each step is in the audit log: asked (with the reason), approved (by whom), ended.
  for (const action of ['access_request.created', 'access_request.approved', 'access_request.ended']) {
    const r = await admin.request.get(`/api/audit?action=${action}&limit=5`);
    const items = (await r.json()).items as { action: string; actor: { label?: string }; details?: unknown }[];
    expect(items.length, action).toBeGreaterThan(0);
    if (action === 'access_request.created') expect(JSON.stringify(items[0])).toContain('Incident #4711');
  }
});

test('lost authenticator: a person recovers it themselves (emailed code, confirmed on their other device) and sets up a new one', async ({
  browser,
}) => {
  const { totp } = await import('../../apps/api/src/lib/crypto.ts');
  const other = await as(browser, 'alice'); // still signed in on her laptop
  const page = await (await browser.newContext()).newPage();
  await page.goto('/login');
  await page.getByLabel('Work email').fill('alice@demo.dnb.local');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await expect(page.getByLabel('Authentication code')).toBeVisible();
  await page.getByRole('button', { name: 'Lost your authenticator app?' }).click();
  await expect(page.getByRole('heading', { name: 'Recover your sign-in' })).toBeVisible();
  await page.getByRole('button', { name: 'Email me a code' }).click();
  await page.getByRole('button', { name: 'Fetch demo code' }).click();
  await expect(page.getByLabel('Code from the email')).toHaveValue(/^\d{6}$/);
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText(/still signed in on another device/)).toBeVisible();
  await shot(page, 'recovery-waiting');

  await other.goto('/portal');
  await expect(other.getByText('Did you ask for this?')).toBeVisible({ timeout: 15_000 });
  await other.getByRole('button', { name: "Yes, it's me" }).click();

  await page.getByRole('button', { name: 'Finish and set up a new authenticator' }).click({ timeout: 20_000 });
  await page.waitForURL(/\/portal\/security/);
  await page.getByRole('button', { name: 'Set up authenticator app' }).click();
  const secret = (await page.getByTestId('totp-secret').innerText()).replace(/\s/g, '');
  await page.getByLabel('Code from the app').fill(totp(secret));
  await page.getByRole('button', { name: 'Confirm' }).click();
  await expect(page.getByText('Authenticator app is set up')).toBeVisible();
  await shot(page, 'recovery-done');
  // Finishing signed her out everywhere else: the laptop's session is over.
  await other.goto('/portal');
  await other.waitForURL(/\/login/);
  sessions.delete('alice');
});

// Last on purpose: it resets Erin's authenticator and blocks Carol's laptop.
test('help desk: the person confirms a reset from their own browser; a stolen laptop is blocked from the portal', async ({
  browser,
}) => {
  const erin = await as(browser, 'erin');
  const admin = await as(browser, 'admin');
  await admin.goto('/admin/users/usr_erin');
  await admin.getByRole('button', { name: 'Reset authenticator' }).click();
  await admin.getByRole('radio', { name: /device they still have/ }).check();
  await admin.getByRole('button', { name: 'Start the check' }).click();
  await expect(admin.getByText(/Waiting for erin@/)).toBeVisible();
  // Erin sees the request in her portal, signed in with MFA, and confirms it's her.
  await erin.goto('/portal');
  await expect(erin.getByText(/wants to reset your authenticator app/)).toBeVisible({ timeout: 15_000 });
  await shot(erin, 'identity-check-portal');
  await erin.getByRole('button', { name: "Yes, it's me" }).click();
  // The reset goes ahead by itself: a setup link for Erin, and a waiting period on her account.
  await expect(admin.getByText(/#mfa-setup=dnbms_/).first()).toBeVisible({ timeout: 15_000 });
  await admin.getByRole('button', { name: 'Done' }).click();
  await expect(admin.getByText(/High and critical apps closed until/)).toBeVisible();
  await shot(admin, 'identity-check-done');

  // Carol's laptop was stolen: she reports it from the portal and it is blocked for good.
  const carol = await as(browser, 'carol');
  await carol.goto('/portal/device');
  await carol.getByRole('button', { name: /Report Carol's MacBook Air lost or stolen/ }).click();
  await carol.getByRole('button', { name: "It's lost or stolen" }).click();
  await expect(carol.getByText('Reported lost or stolen')).toBeVisible();
  await shot(carol, 'device-reported-lost');
  await admin.goto('/admin/users/usr_carol');
  await expect(admin.getByText('Lost or stolen')).toBeVisible();
});
