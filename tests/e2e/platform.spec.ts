import { expect, test, type Browser, type BrowserContextOptions, type Page } from '@playwright/test';
import { FakeSmtp } from '../helpers/smtp.ts';
import { FakeWebhook } from '../helpers/webhook.ts';
import { spawn } from 'node:child_process';
import { connect } from 'node:net';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer as createHttps } from 'node:https';
import { request as httpRequest } from 'node:http';
import type { TLSSocket } from 'node:tls';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';

const PASSWORD = 'demo-only-Passw0rd!';
const shot = (page: Page, name: string) => page.screenshot({ path: `test-results/screens/${name}.png`, fullPage: true });

async function login(page: Page, user: string) {
  await page.goto('/login');
  await page.getByLabel('Work email').fill(`${user}@demo.dnb.local`);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  const mfa = page.getByLabel('Authentication code');
  // Users without MFA go straight in; others get the TOTP step.
  await Promise.race([mfa.waitFor({ timeout: 8000 }).catch(() => undefined), page.waitForURL(/\/(admin|portal)/, { timeout: 8000 }).catch(() => undefined)]);
  if (await mfa.isVisible()) {
    await page.getByRole('button', { name: 'Fetch demo code' }).click();
    await expect(mfa).toHaveValue(/^\d{6}$/);
    await page.getByRole('button', { name: 'Verify', exact: true }).click();
  }
  await page.waitForURL(/\/(admin|portal)/);
}

/** Sign each demo user in once per run and reuse the session (TOTP codes are single-use). */
const sessions = new Map<string, BrowserContextOptions['storageState']>();
async function as(browser: Browser, user: string): Promise<Page> {
  const ctx = await browser.newContext({ storageState: sessions.get(user) });
  const page = await ctx.newPage();
  if (!sessions.has(user)) { await login(page, user); sessions.set(user, await ctx.storageState()); }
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
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  await expect(page).toHaveURL(/\/admin/);
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.getByText(/active sessions/i).first()).toBeVisible();
  await shot(page, '01-admin-overview');
  expect(errors, errors.join('\n')).toEqual([]);
});

test('every admin section renders without errors or blank pages', async ({ browser }) => {
  const page = await as(browser, 'admin');
  const errors: string[] = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`${page.url()}: ${m.text()}`); });
  page.on('pageerror', (e) => errors.push(`${page.url()}: ${e.message}`));
  const sections = ['onboarding', 'users', 'groups', 'devices', 'apps', 'apps/new', 'connectors', 'policies', 'policies/new', 'sessions', 'audit', 'risk', 'identity-providers', 'identity-providers/new', 'settings'];
  for (const s of sections) {
    await page.goto(`/admin/${s}`);
    await expect(page.getByRole('heading', { level: 1 }), s).toBeVisible();
    await page.waitForLoadState('networkidle');
    expect((await page.locator('main').innerText()).trim().length, `${s} has content`).toBeGreaterThan(40);
    await shot(page, `02-admin-${s.replace('/', '-')}`);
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
  const [req] = await Promise.all([page.waitForRequest((r) => r.url().startsWith('http://gitlab.apps.localhost:8080/')), page.reload()]);
  const cookieHeader = (await req.allHeaders()).cookie ?? '';
  expect(cookieHeader).toMatch(/^dnb_app=/);
  expect(cookieHeader).not.toMatch(/dnb_session|dnb_csrf|dnb_device/);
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
  await page.getByLabel('Policy in plain English').fill('Allow Finance to access Grafana from registered devices with MFA');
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

test('passkey: add one, sign in passwordlessly, and reach an app that needs phishing-resistant sign-in', async ({ browser }) => {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  // Chromium's built-in virtual authenticator (platform authenticator with user verification).
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });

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

test('native TCP: copy the dnb command from the portal, run it, and talk to a private TCP service', async ({ browser }) => {
  const page = await as(browser, 'alice');
  await useDemoDevice(page);
  await page.goto('/portal');
  await page.getByRole('button', { name: /^Open Lab echo service/ }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByText(/expires in 4:5\d|expires in 5:00/)).toBeVisible();
  const command = (await dialog.locator('pre, code').filter({ hasText: 'dnb connect echo' }).first().innerText()).trim();
  await shot(page, '11-dnb-connect-dialog');
  const args = command.split(/\s+/).slice(1); // drop "dnb"
  const port = Number(args[args.indexOf('--local-port') + 1]);
  // Run the real CLI exactly as a user would.
  // detached → own process group, so cleanup also stops the tsx child that npx starts.
  const cli = spawn('npx', ['tsx', 'apps/cli/src/cli.ts', ...args], { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
  try {
    let cliOut = '';
    cli.stderr.on('data', (d) => { cliOut += d; });
    await new Promise<void>((resolve, reject) => {
      let out = '';
      cli.stdout.on('data', (d) => { out += d; if (out.includes('is available on 127.0.0.1')) resolve(); });
      cli.stderr.on('data', (d) => { out += d; });
      cli.on('exit', (c) => reject(new Error(`dnb exited ${c}: ${out}`)));
      setTimeout(() => reject(new Error(`dnb did not start: ${out}`)), 20_000);
    });
    const reply = await new Promise<string>((resolve, reject) => {
      const s = connect(port, '127.0.0.1');
      let got = '';
      s.on('data', (d) => { got += d; if (got.includes('Type a line')) s.write('hello do-not-believe\n'); if (got.includes('echo: hello do-not-believe')) { s.end(); resolve(got); } });
      s.on('error', reject);
      setTimeout(async () => {
        // Diagnostics: does the private service answer directly (bypassing the tunnel)?
        const direct = await new Promise<string>((res) => { const d = connect(9122, '127.0.0.1'); let t = ''; d.on('data', (x) => { t += x; d.end(); res(t.slice(0, 60)); }); d.on('error', (e) => res(`direct error: ${e.message}`)); setTimeout(() => res(`direct: no data (${t.length})`), 2000); });
        reject(new Error(`no echo: got=${JSON.stringify(got)} cli=${JSON.stringify(cliOut)} direct=${JSON.stringify(direct)}`));
      }, 10_000);
    });
    expect(reply).toContain('Connected to the Lab echo service');
    expect(reply).toContain('echo: hello do-not-believe');
  } finally { try { process.kill(-cli.pid!, 'SIGTERM'); } catch { /* already gone */ } }
});

test('AI agents: admin creates an agent (secret shown once) and grants an API surface; a user delegates and revokes', async ({ browser }) => {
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
  await expect(admin.getByText(/Allow agent Support copilot to access GitLab using GET on \/api\/v4\/merge_requests/)).toBeVisible();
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
  await expect(alice.getByRole('listitem').filter({ hasText: 'Support copilot' }).first()).toContainText('revoked', { timeout: 15_000 });
});

test('login page offers demo accounts and is usable on a phone', async ({ browser }) => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true });
  const page = await ctx.newPage();
  await page.goto('/login');
  await expect(page.getByLabel('Work email')).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await shot(page, '08-login-mobile');
  await ctx.close();
});

test('browser ↔ device proof: Chromium presenting the device certificate gets in; a copied device cookie without the key does not', async ({ browser }) => {
  // A TLS front end playing the ingress: optional client certificate, forwarded in x-client-cert
  // (any client-supplied value is overwritten), like ingress-nginx auth-tls-pass-certificate-to-upstream.
  const dir = mkdtempSync(join(tmpdir(), 'dnb-mtls-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', join(dir, 'tls.key'), '-out', join(dir, 'tls.crt'), '-days', '1', '-subj', '/CN=*.apps.localhost'], { stdio: 'ignore' });
  const front = createHttps({ key: readFileSync(join(dir, 'tls.key')), cert: readFileSync(join(dir, 'tls.crt')), requestCert: true, rejectUnauthorized: false }, (req, res) => {
    const peer = (req.socket as TLSSocket).getPeerCertificate();
    const headers = { ...req.headers }; delete headers['x-client-cert'];
    if (peer?.raw) headers['x-client-cert'] = encodeURIComponent(`-----BEGIN CERTIFICATE-----\n${peer.raw.toString('base64').match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`);
    const up = httpRequest({ host: '127.0.0.1', port: 8080, method: req.method, path: req.url, headers }, (r) => { res.writeHead(r.statusCode ?? 502, r.headers); r.pipe(res); });
    up.on('error', () => { res.writeHead(502); res.end(); });
    req.pipe(up);
  });
  await new Promise<void>((r) => front.listen(8443, '::', () => r()));
  const appTls = 'https://grafana.apps.localhost:8443';
  try {
    // 1. Alice gets an enrollment code in the portal; the device agent enrolls (key generated locally).
    const alice = await as(browser, 'alice');
    await alice.goto('/portal/device');
    await alice.getByRole('button', { name: 'Get enrollment command' }).click();
    const command = await alice.getByText(/dnb-agent enroll --url/).first().innerText();
    const code = /--code (dnbe_\S+)/.exec(command)![1]!;
    const agent = new DeviceAgent({ stateDir: join(dir, 'agent'), log: () => undefined, collect: async () => ({ osType: 'macos', osVersion: '15.1', diskEncrypted: true, edrRunning: true, firewallEnabled: true, hostname: 'e2e-mbp', evidence: {} }) });
    const enrolled = await agent.enroll('http://localhost:8080', code, 'E2E MacBook');
    writeFileSync(join(dir, 'device.crt'), agent.state!.certPem!); writeFileSync(join(dir, 'device.key'), agent.state!.keyPem);
    await expect(alice.getByText('Device enrolled').first()).toBeVisible();

    // 2. The browser that HOLDS the device key (Chromium presents it via mTLS) opens the claim link.
    const ctxA = await browser.newContext({ storageState: await alice.context().storageState(), ignoreHTTPSErrors: true,
      clientCertificates: [{ origin: appTls, certPath: join(dir, 'device.crt'), keyPath: join(dir, 'device.key') }] });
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
    const b = await ctxB.newPage();
    await b.goto(`${appTls}/`);
    await expect(b.getByRole('heading', { name: 'Grafana needs your device' })).toBeVisible();
    await shot(b, 'browser-cert-refused');
    await ctxA.close(); await ctxB.close();

    // Restore the tenant setting for any later runs.
    await admin.goto('/admin/settings');
    await admin.getByLabel('Require browsers to present the device certificate').uncheck();
    await admin.getByRole('button', { name: /Review & save/ }).click();
    await admin.getByRole('button', { name: /^Apply/ }).click();
  } finally { await new Promise((r) => front.close(r)); }
});

test('authenticator app: a user sets it up from Security (QR + key), and the next sign-in asks for the code', async ({ browser }) => {
  const { totp } = await import('../../apps/api/src/lib/crypto.ts');
  const ctx = await browser.newContext(); const page = await ctx.newPage();
  await login(page, 'bob'); // seeded without MFA
  await page.goto('/portal/security');
  // A password alone is not enough to enroll a first authenticator (R16): Bob is told to ask IT.
  await expect(page.getByText('Ask IT for a setup link')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Set up authenticator app' })).toHaveCount(0);
  // IT issues a one-time link from Bob's user page.
  const admin = await as(browser, 'admin');
  await admin.goto('/admin/users/usr_bob');
  await admin.getByRole('button', { name: 'MFA setup link' }).click();
  const link = (await admin.getByText(/#mfa-setup=dnbms_/).first().innerText()).trim();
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

test('emergency access: create a sealed account, sign in with it (everyone sees the alarm), end it, reseal', async ({ browser }) => {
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
  const creds = { org: await read('Organization'), account: await read('Emergency account'), password: await read('Emergency password'), secret: await read('Authenticator secret') };
  expect(creds.account).toMatch(/^bg-[a-z2-7]{8}$/);
  await shot(admin, 'emergency-credentials');
  await admin.getByRole('button', { name: "I've sealed them" }).click();
  await expect(admin.getByText('Sealed', { exact: true })).toBeVisible();

  // Single sign-on is "down": someone opens the envelope and uses the link on the sign-in page.
  const ctx = await browser.newContext(); const em = await ctx.newPage();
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

test('emergency mode: mark an app eligible, turn it on during an outage (everyone sees it), end it', async ({ browser }) => {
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

test('email, Slack and Teams: set them up, invite someone by email, and get alerts about a locked account', async ({ browser }) => {
  test.setTimeout(120_000);
  const smtp = await new FakeSmtp().start(undefined, 2599); const chat = await new FakeWebhook().start();
  try {
    const page = await as(browser, 'admin');
    await page.goto('/admin/settings');
    const card = page.locator('#email');
    await card.getByLabel('Encryption').selectOption('none');
    await card.getByLabel(/^Server/).fill('localhost'); await card.getByLabel(/^Port/).fill('2599');
    await card.getByLabel(/^Sender address/).fill('it@corp.test'); await card.getByLabel(/^Sender name/).fill('Corp IT');
    await card.getByRole('button', { name: 'Save mail server' }).click();
    await card.getByRole('button', { name: 'Send test email' }).click();
    await expect(card.getByText('Test email sent')).toBeVisible();
    await expect(card.getByText('Working')).toBeVisible();
    expect(smtp.mails.map((m) => m.to)).toEqual([['admin@demo.dnb.local']]);
    await expect(page.locator('#alerts').getByText('admin@demo.dnb.local')).toBeVisible();
    await card.scrollIntoViewIfNeeded(); await shot(page, '15-email-settings');

    for (const [kind, name, path] of [['slack', '#security', '/slack'], ['teams', 'IT team', '/teams']] as const) {
      await page.locator('#alert-channels').getByRole('button', { name: 'Add channel' }).click();
      const add = page.getByRole('dialog');
      await add.getByLabel('Where').selectOption(kind); await add.getByLabel(/^Name/).fill(name); await add.getByLabel(/^Webhook URL/).fill(chat.url(path));
      await add.getByRole('button', { name: 'Add channel' }).click();
      await page.getByTestId(`channel-${name}`).getByRole('button', { name: 'Send test' }).click();
      await expect(page.getByTestId(`channel-${name}`).getByText('Test message sent')).toBeVisible();
    }
    expect(chat.posts.map((p) => p.path)).toEqual(['/slack', '/teams']);
    await page.locator('#alert-channels').scrollIntoViewIfNeeded(); await shot(page, '16-alert-channels');

    await page.goto('/admin/users');
    await page.getByRole('button', { name: 'Invite user' }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel(/^Email/).fill('erin@corp.test'); await dialog.getByLabel(/^Name/).fill('Erin Example');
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
    for (let i = 0; i < 5; i++) await api.post('/api/auth/login', { data: { email: 'erin@corp.test', password: 'wrong' } });
    await expect.poll(() => smtp.mails.find((m) => m.subject.includes('Account locked'))?.text ?? '', { timeout: 30_000 }).toContain('erin@corp.test');
    await expect.poll(() => chat.posts.filter((p) => JSON.stringify(p.body).includes('erin@corp.test')).map((p) => p.path).sort((a, b) => a.localeCompare(b)), { timeout: 30_000 }).toEqual(['/slack', '/teams']);

    await page.goto('/admin/settings');
    await page.locator('#email').getByRole('button', { name: 'Remove' }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Remove mail server' }).click();
    await expect(page.locator('#alerts').getByText('Set up email first')).toBeVisible();
    for (const name of ['#security', 'IT team']) { await page.getByRole('button', { name: `Remove ${name}` }).click(); await page.getByRole('dialog').getByRole('button', { name: 'Remove channel' }).click(); await expect(page.getByTestId(`channel-${name}`)).toHaveCount(0); }
  } finally { await smtp.stop(); await chat.stop(); }
});
