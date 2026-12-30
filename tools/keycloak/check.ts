/**
 * Single sign-on against a real identity provider: Keycloak in Docker (`make test-keycloak`).
 * The other suites use our own stand-ins; here Keycloak's OpenID Connect and SAML, its sign-in pages and its real
 * tokens and signatures are used, in a real browser. Needs Docker and Playwright's browser (make e2e-setup).
 *   --keep   set up OpenID Connect, then keep everything running to click through by hand (`make demo-keycloak`)
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { chromium, type Browser, type BrowserContext, type Page } from '@playwright/test';
import { base32Encode, totp } from '../../apps/api/src/lib/crypto.ts';
import { Client, createHarness, DEMO_DOMAIN, DEMO_PASSWORD, type Harness } from '../../tests/helpers/harness.ts';
import { createServer, type Server } from 'node:http';
import { Connector } from '../../apps/connector/src/connector.ts';
import { tmpdir } from 'node:os';
import { CONSOLE, must, ok, sleep, step, waitFor } from '../demo/lib.ts';

const KC = 'http://localhost:8180';
const REALM = `${KC}/realms/acme`;
const NAME = 'dnb-test-keycloak';
const IMAGE = 'quay.io/keycloak/keycloak:26.4';
const PASSWORD = 'keycloak-test-only';
const KEEP = process.argv.includes('--keep');
/** Keycloak's own id of our client, chosen here so that nobody has to look it up. */
const CLIENT_ID = '6f0b1c5e-0000-4000-8000-646e62000001';
/** Otto's authenticator app. Keycloak keeps the key as text; an app takes it in Base32. */
const OTTO_KEY = 'keycloak-test-otto-1';
const OTTO_APP = base32Encode(Buffer.from(OTTO_KEY));
const DOCKER = ['/usr/bin/docker', '/usr/local/bin/docker', '/opt/homebrew/bin/docker', '/snap/bin/docker'].find((p) =>
  existsSync(p),
);
function docker(...a: string[]) {
  if (!DOCKER) throw new Error('This check needs Docker.');
  return execFileSync(DOCKER, a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}
const quietly = (f: () => unknown) => {
  try {
    f();
  } catch {
    /* already gone */
  }
};
const expect = (cond: unknown, what: string) => {
  if (!cond) throw new Error(`expected: ${what}`);
};

const STATE = mkdtempSync(join(tmpdir(), 'dnb-kc-')); // the connector's keys; removed at the end
let h: Harness | undefined;
let browser: Browser | undefined;
let connector: Connector | undefined;
let page: Server | undefined;
async function cleanup() {
  connector?.stop();
  page?.close();
  rmSync(STATE, { recursive: true, force: true });
  await browser?.close().catch(() => undefined);
  quietly(() => docker('rm', '-f', NAME));
  await h?.close().catch(() => undefined);
}

// ---- Keycloak administration ----
async function kc(path: string, body?: unknown, method = body ? 'POST' : 'GET') {
  const t = (await (
    await fetch(`${KC}/realms/master/protocol/openid-connect/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: 'admin',
        password: PASSWORD,
      }),
    })
  ).json()) as { access_token: string };
  const r = await fetch(`${KC}/admin/realms${path}`, {
    method,
    headers: { authorization: `Bearer ${t.access_token}`, 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) throw new Error(`Keycloak ${method} ${path}: ${r.status} ${await r.text()}`);
  return r;
}
const person = (username: string, first: string, emailVerified: boolean, groups: string[]) => ({
  username,
  email: `${username}@${DEMO_DOMAIN}`,
  emailVerified,
  firstName: first,
  lastName: 'Example',
  enabled: true,
  groups,
  credentials: [{ type: 'password', value: PASSWORD, temporary: false }],
});
const otto = () => {
  const p = person('otto', 'Otto', true, ['eng']);
  return {
    ...p,
    credentials: [
      ...p.credentials,
      {
        type: 'otp',
        secretData: JSON.stringify({ value: OTTO_KEY }),
        credentialData: JSON.stringify({ subType: 'totp', digits: 6, period: 30, counter: 0, algorithm: 'HmacSHA1' }),
      },
    ],
  };
};
const samlAttribute = (name: string, user: string) => ({
  name,
  protocol: 'saml',
  protocolMapper: 'saml-user-property-mapper',
  config: { 'user.attribute': user, 'attribute.name': name, 'attribute.nameformat': 'Basic' },
});

// ---- The browser ----
const fillIn = async (p: Page, who: string) => {
  await p.locator('#username').fill(who);
  await p.locator('#password').fill(PASSWORD);
  await p.locator('#kc-login').click();
};
const me = async (c: BrowserContext) =>
  (
    (await (await c.request.get(`${CONSOLE}/api/auth/session`)).json()) as {
      user: { email: string; roles: string[] } | null;
    }
  ).user;
/** A new browser signs in through the sign-in page. Returns its context. */
async function sso(provider: string, who: string) {
  const c = await browser!.newContext();
  const p = await c.newPage();
  await p.goto(`${CONSOLE}/login`);
  await p.getByRole('link', { name: `Continue with ${provider}` }).click();
  await fillIn(p, who);
  await p.waitForURL((u) => u.origin === CONSOLE && !u.pathname.startsWith('/api/'));
  await p.waitForLoadState('networkidle');
  return { c, p, user: await me(c) };
}
async function passwordSignIn() {
  const c = await browser!.newContext();
  const p = await c.newPage();
  await h!.db.query(`UPDATE users SET mfa_last_step = NULL WHERE id = 'usr_admin'`);
  await p.goto(`${CONSOLE}/login`);
  await p.getByLabel('Work email').fill(`admin@${DEMO_DOMAIN}`);
  await p.getByLabel('Password').fill(DEMO_PASSWORD);
  await p.getByRole('button', { name: 'Sign in', exact: true }).click();
  await p.getByRole('button', { name: 'Fetch demo code' }).click();
  await p.getByRole('button', { name: 'Verify', exact: true }).click();
  await p.waitForURL(/\/admin/);
  return { c, p };
}
/** Otto signs in with password and code. How strong is that for DNB? Keycloak takes each code once, so every sign-in waits for a new one. */
let lastCode = '';
async function ottosStrength() {
  await waitFor('a new code', async () => totp(OTTO_APP) !== lastCode, 40);
  lastCode = totp(OTTO_APP);
  const c = await browser!.newContext();
  const p = await c.newPage();
  await p.goto(`${CONSOLE}/login`);
  await p.getByRole('link', { name: 'Continue with Keycloak' }).first().click();
  await fillIn(p, 'otto');
  await p.locator('#otp').fill(lastCode);
  await p.locator('#kc-login').click();
  await p.waitForURL((u) => u.origin === CONSOLE && !u.pathname.startsWith('/api/'));
  const how = (
    (await (await c.request.get(`${CONSOLE}/api/auth/session`)).json()) as { user: { authStrength: string } | null }
  ).user?.authStrength;
  expect((await opensPayslips(c)) === (how === 'mfa'), `an app that needs MFA opens only with it (${how})`);
  return how;
}
const forgetKeycloak = (c: BrowserContext) => c.clearCookies({ path: /^\/realms\// });
/** Test login as the setup wizard does it, then enable. */
async function testAndEnable(admin: Client, p: Page, id: string, kind: string) {
  await p.goto(`${CONSOLE}/api/auth/${kind}/${id}/start?test=1`);
  await p.locator('#username').or(p.getByText(/error/i)).first().waitFor();
  expect(await p.locator('#username').count(), `Keycloak's sign-in page, got ${p.url().slice(0, 300)}`);
  await fillIn(p, 'alice');
  await p.waitForURL(/[?&]test=/);
  const r = (await admin.get(`/api/identity-providers/${id}`)).body.last_test_result;
  expect(p.url().endsWith('test=success'), `a successful test login, got ${JSON.stringify(r)}`);
  must(await admin.patch(`/api/identity-providers/${id}`, { enabled: true }), 'enable');
  ok(`test login: ${JSON.stringify(r)}`);
  await forgetKeycloak(p.context());
}
/** Security page: link the signed-in account, first as the wrong person. */
async function link(p: Page, button: string) {
  await p.goto(`${CONSOLE}/portal/security`);
  await p.getByRole('button', { name: button }).click();
  await fillIn(p, 'alice');
  await p.getByText('different email address').waitFor();
  ok('signing in at Keycloak as someone else links nothing');
  await forgetKeycloak(p.context());
  await p.getByRole('button', { name: button }).click();
  await fillIn(p, 'admin');
  await p.getByText('Your account is linked').waitFor();
  ok('the administrator links their own account');
  await forgetKeycloak(p.context());
}

/** What Okta and others do by themselves: name the methods a person used (`amr`). In Keycloak each step gets its name, and a mapper sends them. */
async function reportSecondFactor() {
  const steps = (await (await kc('/acme/authentication/flows/browser/executions')).json()) as {
    id: string;
    providerId?: string;
  }[];
  for (const [provider, name] of [
    ['auth-username-password-form', 'pwd'],
    ['auth-otp-form', 'otp'],
  ] as const) {
    const id = /^[0-9a-f-]{36}$/.exec(steps.find((x) => x.providerId === provider)?.id ?? '')?.[0];
    if (!id) throw new Error(`Keycloak has no step ${provider}`);
    await kc(`/acme/authentication/executions/${encodeURIComponent(id)}/config`, {
      alias: `dnb-${name}`,
      config: { 'default.reference.value': name, 'default.reference.maxAge': '3600' },
    });
  }
  await kc(`/acme/clients/${CLIENT_ID}/protocol-mappers/models`, {
    name: 'amr',
    protocol: 'openid-connect',
    protocolMapper: 'oidc-amr-mapper',
    config: { 'claim.name': 'amr', 'id.token.claim': 'true' },
  });
}

/** A small private app that needs MFA, behind a real connector. */
async function payslips(admin: Client) {
  page = createServer((req, res) => {
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end(
      // nosemgrep: raw-html-format -- a page of this check, for its own browser
      `<h1>Payslips</h1><p>Opened by ${String(req.headers['x-dnb-user-email'])}, signed in with: ${String(req.headers['x-dnb-auth-strength'])}</p>`,
    );
  });
  await new Promise<void>((r) => {
    page!.listen(0, '127.0.0.1', () => r());
  });
  connector = new Connector({
    controlPlaneUrl: CONSOLE,
    enrollmentToken: h!.enrollmentToken,
    stateDir: STATE,
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await connector.start();
  const app = await admin.post('/api/apps', {
    name: 'Payslips',
    appType: 'web',
    protocol: 'http',
    internalHost: '127.0.0.1',
    internalPort: (page.address() as { port: number }).port,
    publicAlias: 'payslips',
    sensitivity: 'low',
    connectorGroupId: 'cg_hq',
  });
  must(app, 'an app');
  must(
    await admin.post('/api/policies', {
      name: 'Engineering opens Payslips with MFA',
      effect: 'allow',
      subjects: { groups: ['grp_engineering'] },
      targets: { applications: [app.body.id] },
      conditions: { minAuthStrength: 'mfa' },
    }),
    'its rule',
  );
  must(await admin.post(`/api/apps/${app.body.id}/publish`), 'publishing it');
}
const opensPayslips = async (c: BrowserContext) =>
  (
    (await (await c.request.get(`${CONSOLE}/api/portal/apps`)).json()) as {
      items: { name: string; decision: { outcome: string } }[];
    }
  ).items.some((a) => a.name === 'Payslips' && a.decision.outcome === 'ALLOW');

async function keepRunning() {
  console.log(`
DNB and Keycloak are running. Everything is made up and is deleted at the end.

  DNB            ${CONSOLE}
    administrator  admin@${DEMO_DOMAIN}   password ${DEMO_PASSWORD}   (then "Fetch demo code")
  "Continue with Keycloak"
    alice          password ${PASSWORD}   no second factor
    otto           password ${PASSWORD}   and a code from an authenticator app with the key ${OTTO_APP}
  Keycloak       ${KC}/admin   admin / ${PASSWORD}

Try this:
  1. In a private window, continue with Keycloak as otto. Payslips needs MFA and stays closed: Keycloak doesn't say that a code was used.
  2. As the administrator: Identity providers → Keycloak → Edit → "Everyone who signs in here has used a second factor".
  3. Sign otto out and in again: Payslips opens.

On a server? From your computer: ssh -L 8080:localhost:8080 -L 8180:localhost:8180 <server>
Ctrl-C stops and deletes everything.`);
  await browser?.close();
  await new Promise<void>((r) => {
    process.once('SIGINT', () => r());
    process.once('SIGTERM', () => r());
  });
}

async function main() {
  const webDist = resolve('apps/web/dist');
  if (!existsSync(join(webDist, 'index.html'))) throw new Error('Build the console first: npm run build -w @dnb/web');
  step('Starting Keycloak and DNB');
  quietly(() => docker('rm', '-f', NAME));
  docker(
    'run',
    '-d',
    '--name',
    NAME,
    '-p',
    '127.0.0.1:8180:8080',
    '-e',
    'KC_BOOTSTRAP_ADMIN_USERNAME=admin',
    '-e',
    `KC_BOOTSTRAP_ADMIN_PASSWORD=${PASSWORD}`,
    IMAGE,
    'start-dev',
  );
  await waitFor('Keycloak', async () => (await fetch(`${KC}/realms/master`)).ok, 180);
  await kc('', {
    realm: 'acme',
    enabled: true,
    sslRequired: 'none',
    groups: [{ name: 'eng' }],
    users: [
      person('admin', 'Ada', true, []),
      person('alice', 'Alice', true, ['eng']),
      person('bob', 'Bob', false, []),
      person('newcomer', 'Nina', true, ['eng']),
      otto(),
    ],
  });
  h = await createHarness({ publicUrl: CONSOLE, webOrigin: CONSOLE, webDist, allowPrivateIdpUrls: true });
  await h.app.listen({ port: 8080, host: '127.0.0.1' });
  browser = await chromium.launch();
  const admin = new Client(h.app);
  await admin.login('admin');
  ok(`Keycloak ${JSON.parse(docker('inspect', NAME))[0].Config.Labels.version}, console ${CONSOLE}`);
  const groupMappings = [{ claim: 'eng', groupId: 'grp_engineering' }];
  const groupsOf = async (user: string) =>
    (
      await h!.db.query<{ g: string }>(
        `SELECT m.group_id AS g FROM group_memberships m JOIN users u ON u.id = m.user_id WHERE u.email = $1 AND m.source = 'idp'`,
        [`${user}@${DEMO_DOMAIN}`],
      )
    ).map((r) => r.g);

  step('1. OpenID Connect');
  await kc('/acme/clients', {
    id: CLIENT_ID,
    clientId: 'dnb',
    protocol: 'openid-connect',
    publicClient: false,
    secret: PASSWORD,
    standardFlowEnabled: true,
    redirectUris: [`${CONSOLE}/api/auth/oidc/callback/*`],
    attributes: { 'pkce.code.challenge.method': 'S256' },
    protocolMappers: [
      {
        name: 'groups',
        protocol: 'openid-connect',
        protocolMapper: 'oidc-group-membership-mapper',
        config: { 'claim.name': 'groups', 'full.path': 'false', 'id.token.claim': 'true' },
      },
    ],
  });
  const oidc = await admin.post('/api/identity-providers', {
    name: 'Keycloak',
    kind: 'oidc',
    issuerUrl: REALM,
    clientId: 'dnb',
    clientSecret: PASSWORD,
    groupMappings,
  });
  must(oidc, 'OIDC provider');
  const { p } = await passwordSignIn();
  await testAndEnable(admin, p, oidc.body.id, 'oidc');
  await payslips(admin);
  if (KEEP) {
    await keepRunning();
    return;
  }
  const alice = await sso('Keycloak', 'alice');
  expect(alice.user?.email === `alice@${DEMO_DOMAIN}`, 'Alice signed in');
  ok('an existing user signs in (address verified at Keycloak)');
  const fresh = await sso('Keycloak', 'newcomer');
  expect(fresh.user?.roles.join() === 'user', 'a new user with the user role only');
  ok('a new person gets an account with no special rights');
  expect((await groupsOf('newcomer')).join() === 'grp_engineering', 'the group from Keycloak');
  ok('their Keycloak group arrives');
  const bob = await sso('Keycloak', 'bob');
  expect(!bob.user && bob.p.url().endsWith('error=unverified_email'), `Bob refused, got ${bob.p.url()}`);
  ok('an unverified address is refused');
  const early = await sso('Keycloak', 'admin');
  expect(!early.user && early.p.url().endsWith('error=admin_link_refused'), `refused, got ${early.p.url()}`);
  ok('an administrator who has not linked is refused');
  await link(p, 'Link to Keycloak');
  const ada = await sso('Keycloak', 'admin');
  expect(ada.user?.roles.includes('super_admin'), 'Ada signed in as an administrator');
  ok('now the administrator signs in with Keycloak');

  step('1b. The second factor at Keycloak');
  expect((await ottosStrength()) === 'password', 'password only');
  ok('Otto uses a code at Keycloak, but Keycloak does not say so (like Google): password only');
  must(await admin.patch(`/api/identity-providers/${oidc.body.id}`, { trustMfa: true }), 'say that everyone uses one');
  expect((await ottosStrength()) === 'mfa', "MFA on the administrator's word");
  ok('an administrator says that everyone uses one: MFA');
  must(await admin.patch(`/api/identity-providers/${oidc.body.id}`, { trustMfa: false }), 'take it back');
  await reportSecondFactor();
  expect((await ottosStrength()) === 'mfa', 'MFA as reported');
  ok("Keycloak is told to report it (like Okta): MFA, without anyone's word");
  must(await admin.patch(`/api/identity-providers/${oidc.body.id}`, { trustMfa: true }), 'say it again');
  const only = await sso('Keycloak', 'alice');
  const how = (
    (await (await only.c.request.get(`${CONSOLE}/api/auth/session`)).json()) as { user: { authStrength: string } }
  ).user.authStrength;
  expect(how === 'password', `Alice without a second factor stays password only, got ${how}`);
  ok('Alice has none, and Keycloak says so: password only, whatever the administrator said');
  must(await admin.patch(`/api/identity-providers/${oidc.body.id}`, { trustMfa: false }), 'take it back');

  step('2. SAML');
  const metadata = await (await fetch(`${REALM}/protocol/saml/descriptor`)).text();
  const saml = await admin.post('/api/identity-providers', {
    name: 'Keycloak SAML',
    kind: 'saml',
    samlMetadata: metadata,
    groupMappings,
  });
  must(saml, "SAML provider (from Keycloak's metadata)");
  await kc('/acme/clients', {
    clientId: saml.body.spEntityId,
    protocol: 'saml',
    redirectUris: [saml.body.acsUrl],
    attributes: {
      'saml.assertion.signature': 'true',
      'saml.server.signature': 'true',
      'saml.client.signature': 'false',
      'saml.force.post.binding': 'true',
      saml_assertion_consumer_url_post: saml.body.acsUrl,
      saml_name_id_format: 'persistent',
    },
    protocolMappers: [
      samlAttribute('email', 'email'),
      samlAttribute('displayName', 'firstName'),
      {
        name: 'groups',
        protocol: 'saml',
        protocolMapper: 'saml-group-membership-mapper',
        config: { 'attribute.name': 'groups', 'attribute.nameformat': 'Basic', single: 'true', 'full.path': 'false' },
      },
    ],
  });
  await testAndEnable(admin, p, saml.body.id, 'saml');
  await link(p, 'Link to Keycloak SAML instead');
  const viaSaml = await sso('Keycloak SAML', 'admin');
  expect(viaSaml.user?.email === `admin@${DEMO_DOMAIN}`, `Ada signed in with SAML, got ${viaSaml.p.url()}`);
  ok('the administrator signs in with SAML');

  step('3. Only single sign-on, and then Keycloak goes down');
  must(await admin.patch('/api/settings', { localLoginEnabled: false }), 'passwords off');
  ok('passwords are off: a super admin is linked');
  const safe = (await admin.post('/api/emergency-access', { label: 'Safe' })).body;
  docker('stop', '-t', '2', NAME);
  await sleep(500);
  const c = await browser.newContext();
  const q = await c.newPage();
  await q.goto(`${CONSOLE}/login`);
  await q
    .getByRole('link', { name: 'Continue with Keycloak SAML' })
    .click()
    .catch(() => undefined);
  // Not only "nobody is signed in", which is true before anybody tries: no sign-in form of Keycloak comes, and passwords don't help.
  await sleep(1000);
  expect((await q.locator('#username').count()) === 0, 'Keycloak shows no sign-in form');
  const pw = await fetch(`${CONSOLE}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: CONSOLE },
    body: JSON.stringify({ email: `admin@${DEMO_DOMAIN}`, password: DEMO_PASSWORD }),
  });
  expect(pw.status >= 400, `the password sign-in is off, got ${pw.status}`);
  expect(!(await me(c)), 'nobody signs in while Keycloak is down');
  ok('nobody can sign in');
  await q.goto(`${CONSOLE}/login/emergency`);
  await q.getByLabel('Organization').fill(safe.organization);
  await q.getByLabel('Emergency account').fill(safe.account);
  await q.getByLabel('Emergency password').fill(safe.password);
  await q.getByLabel('Authentication code').fill(totp(safe.totpSecret));
  await q.getByRole('button', { name: 'Sign in with emergency access' }).click();
  await q.waitForURL(/\/admin/);
  ok('the emergency account works');
  console.log('\nSingle sign-on works with Keycloak, with OpenID Connect and SAML.');
}

let failed = false;
// Stopped from outside (Ctrl-C, or `make verify`): the container and the connector's keys go, too.
if (!KEEP)
  for (const s of ['SIGINT', 'SIGTERM'] as const) process.once(s, () => void cleanup().finally(() => process.exit(1)));
try {
  await main();
} catch (e) {
  failed = true;
  // On one line: the message can hold an answer from outside, which must not look like lines of this check.
  console.error(`\nCheck failed: ${(e as Error).message.replace(/[\r\n]+/g, ' | ')}`);
}
await cleanup();
process.exit(failed ? 1 : 0);
