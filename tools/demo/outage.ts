/**
 * Demo: single sign-on goes down, and what the emergency accounts and emergency mode do about it
 * (`make demo-outage`). On this machine only, no Docker.
 *
 *   console            http://localhost:8080   the real API and console, demo data in memory
 *   chat               http://localhost:8026   stands in for the Slack channel that gets the alerts
 *   identity provider  http://localhost:8027   a small OpenID Connect provider that the demo stops and starts
 *
 * It plays the whole outage through the API and checks every step, then stays up so you can do it yourself.
 *   --once       exit when done
 *   --screens    also save screenshots in test-results/demo-outage/ (needs Playwright's browser)
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { existsSync, mkdirSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { parseArgs } from 'node:util';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { alertSweep } from '../../apps/api/src/services/alerts.ts';
import { startJobs } from '../../apps/api/src/services/jobs.ts';
import {
  Client,
  createHarness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
  FakeConnector,
  type Harness,
} from '../../tests/helpers/harness.ts';
import { CHAT, CONSOLE, esc, must, ok, posts, startChat, step, stopChat, waitFor } from './lib.ts';

const { values: opt } = parseArgs({
  options: { once: { type: 'boolean', default: false }, screens: { type: 'boolean', default: false } },
});
const IDP = 'http://localhost:8027';
const CLIENT_ID = 'dnb';
const APP = 'app_gitlab';

// ---- The identity provider: pick a person, no password ----
const PEOPLE: Record<string, string> = { alice: 'Alice Engineer', admin: 'Ada Admin' };
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const codes = new Map<string, { who: string; nonce: string; challenge: string }>();
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
function idToken(who: string, nonce: string) {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg: 'RS256', kid: 'demo' })}.${b64({ iss: IDP, aud: CLIENT_ID, iat: now, exp: now + 300, nonce, sub: who, email: `${who}@${DEMO_DOMAIN}`, email_verified: true, name: PEOPLE[who], amr: ['pwd', 'mfa'], auth_time: now })}`;
  return `${body}.${sign('sha256', Buffer.from(body), privateKey).toString('base64url')}`;
}
const idp = createServer((req, res) => {
  const u = new URL(req.url ?? '/', IDP);
  const q = u.searchParams;
  const json = (o: unknown, status = 200) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(o));
  };
  if (u.pathname === '/.well-known/openid-configuration')
    return json({
      issuer: IDP,
      authorization_endpoint: `${IDP}/authorize`,
      token_endpoint: `${IDP}/token`,
      jwks_uri: `${IDP}/jwks`,
    });
  if (u.pathname === '/jwks')
    return json({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'demo', alg: 'RS256' }] });
  if (u.pathname === '/authorize' && (q.get('redirect_uri') ?? '').startsWith(`${CONSOLE}/api/auth/oidc/callback/`)) {
    const links = Object.entries(PEOPLE).map(([who, name]) => {
      const code = randomBytes(16).toString('hex');
      codes.set(code, { who, nonce: q.get('nonce') ?? '', challenge: q.get('code_challenge') ?? '' });
      return `<a id="${who}" href="${esc(`${q.get('redirect_uri')}?${new URLSearchParams({ code, state: q.get('state') ?? '' })}`)}">${esc(name)}</a>`;
    });
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    const page = `<!doctype html><meta charset="utf-8"><title>Acme SSO (demo)</title><style>body{font:16px system-ui,sans-serif;max-width:320px;margin:80px auto;color:#0f172a}a{display:block;padding:12px;margin:10px 0;border:1px solid #cbd5e1;border-radius:8px;color:inherit;text-decoration:none}</style><h1>Acme SSO</h1><p>Sign in as</p>${links.join('')}`;
    return res.end(page); // NOSONAR: everything from the request goes through esc() above
  }
  if (u.pathname === '/token' && req.method === 'POST') {
    let raw = '';
    req.on('data', (d) => (raw += d));
    req.on('end', () => {
      const f = new URLSearchParams(raw);
      const c = codes.get(f.get('code') ?? '');
      codes.delete(f.get('code') ?? '');
      if (
        !c ||
        createHash('sha256')
          .update(f.get('code_verifier') ?? '')
          .digest('base64url') !== c.challenge
      )
        return json({ error: 'invalid_grant' }, 400);
      json({ id_token: idToken(c.who, c.nonce) });
    });
    return;
  }
  json({ error: 'not_found' }, 404);
});
const startIdp = () =>
  new Promise<void>((r, x) => {
    idp.once('error', x);
    idp.listen(8027, 'localhost', () => {
      idp.off('error', x);
      r();
    });
  });
const stopIdp = () =>
  new Promise<void>((r) => {
    idp.close(() => r());
    idp.closeAllConnections();
  });

let h: Harness | undefined;
let connector: FakeConnector | undefined;
let beat: NodeJS.Timeout | undefined;
let stopJobs: (() => void) | undefined;
let closing = false;
async function cleanup() {
  if (closing) return;
  closing = true;
  stopJobs?.();
  clearInterval(beat);
  connector?.stop();
  stopChat();
  if (idp.listening) await stopIdp();
  await h?.close().catch(() => undefined);
}
const quit = () => void cleanup().then(() => process.exit(0));
for (const s of ['SIGINT', 'SIGTERM'] as const) process.on(s, quit);

const expect = (cond: unknown, what: string) => {
  if (!cond) throw new Error(`expected: ${what}`);
};
/** The alert about `title` in the chat channel; the demo does not sit out the pauses between messages. */
async function alerted(title: string, detail: string) {
  const seen = posts.length;
  await h!.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
  await alertSweep(h!.app.deps);
  await waitFor(`alert "${title}"`, () =>
    posts.slice(seen).find((p) => p.title.includes(title) && p.items.join().includes(detail)),
  );
  ok(`alert in the chat channel: "${title}"`);
}
let idpId = '';
/** The provider's page, a click on the person, our callback. Returns where the browser lands. */
async function atIdp(c: Client, url: string, who: string) {
  const html = await (await fetch(url)).text();
  const link = new RegExp(`id="${who}" href="([^"]+)"`)
    .exec(html)![1]!
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
  return String((await c.get(link.slice(CONSOLE.length))).headers.location);
}
/** A whole sign-in as the browser does it, starting at our page. */
async function sso(who: string, opts: { client?: Client; test?: boolean } = {}) {
  const c = opts.client ?? new Client(h!.app);
  const start = await c.get(`/api/auth/oidc/${idpId}/start${opts.test ? '?test=1' : ''}`);
  return { c, landed: await atIdp(c, String(start.headers.location), who) };
}
async function signIn(who: string) {
  const { c, landed } = await sso(who);
  const s = await c.get('/api/auth/session');
  if (s.body.user?.email !== `${who}@${DEMO_DOMAIN}`) throw new Error(`${who} could not sign in (${landed})`);
  return c;
}
const aliceOnLaptop = async () => {
  const c = await signIn('alice');
  must(await c.post('/api/portal/devices/dev_alice_mbp/use-demo'), 'laptop');
  return c;
};
const opens = async (c: Client) => {
  const { page, launch } = await c.openApp(APP);
  if (!page?.text.includes('GitLab (demo)'))
    throw new Error(`GitLab did not open: ${(page ?? launch).text.slice(0, 200)}`);
};
const refused = async (c: Client, app: string, code: string) => {
  const r = await c.post(`/api/portal/apps/${app}/access`);
  expect(
    r.status === 403 && JSON.stringify(r.body).includes(code),
    `${app} refused with ${code}, got ${r.status} ${r.text.slice(0, 200)}`,
  );
};
interface Envelope {
  id: string;
  organization: string;
  account: string;
  password: string;
  totpSecret: string;
}
const show = (e: Envelope) =>
  console.log(
    `        organization  ${e.organization}\n        account       ${e.account}\n        password      ${e.password}`,
  );

async function main() {
  const webDist = resolve('apps/web/dist');
  if (!existsSync(join(webDist, 'index.html'))) throw new Error('Build the console first: npm run build -w @dnb/web');
  step('Starting the identity provider, the chat page and DNB');
  await startIdp();
  await startChat();
  h = await createHarness({ publicUrl: CONSOLE, webOrigin: CONSOLE, webDist, allowPrivateIdpUrls: true });
  await h.app.listen({ port: 8080, host: '127.0.0.1' });
  connector = new FakeConnector(h.app, (job) => ({
    ok: true,
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: `<h1>${job.appId === APP ? 'GitLab' : 'Internal app'} (demo)</h1><p>You reached the private app through DNB.</p>`,
  }));
  await connector.register(h.enrollmentToken);
  await connector.heartbeat();
  connector.start();
  beat = setInterval(() => void connector!.heartbeat(), 10_000);
  ok(`console ${CONSOLE}`);

  step('1. Calm times: set up single sign-on, and prepare for the day it fails');
  const ada = new Client(h.app);
  await ada.login('admin');
  const made = await ada.post('/api/identity-providers', {
    name: 'Acme SSO',
    kind: 'oidc',
    issuerUrl: IDP,
    clientId: CLIENT_ID,
    clientSecret: 'demo',
  });
  must(made, 'identity provider');
  idpId = made.body.id;
  const test = await sso('admin', { client: ada, test: true });
  expect(test.landed.endsWith('test=success'), `test login, got ${test.landed}`);
  must(await ada.patch(`/api/identity-providers/${idpId}`, { enabled: true }), 'enable');
  expect(
    (await ada.patch('/api/settings', { localLoginEnabled: false })).status === 400,
    'passwords stay on while no administrator can use single sign-on',
  );
  const link = await ada.post('/api/auth/sso-link', { providerId: idpId });
  must(link, 'link');
  expect((await atIdp(ada, link.body.url, 'admin')).endsWith('sso=linked'), "Ada's account is linked");
  ok('Ada, the administrator, links her account to Acme SSO');
  must(await ada.patch('/api/settings', { localLoginEnabled: false }), 'password sign-in off');
  ok('everyone signs in with Acme SSO; passwords are off');
  must(
    await ada.post('/api/settings/alert-channels', { kind: 'slack', name: '#security-alerts', url: `${CHAT}/slack` }),
    'chat channel',
  );
  ok('alerts go to #security-alerts');
  must(await ada.put(`/api/apps/${APP}/emergency/eligible`, { eligible: true }), 'eligible');
  ok('GitLab is marked as critical: it may be put in emergency mode');
  const sealed = await ada.post('/api/emergency-access', { label: 'Office safe' });
  must(sealed, 'emergency account');
  let envelope: Envelope = sealed.body;
  ok('emergency account created; its credentials are shown once and go into a sealed envelope:');
  show(envelope);
  await alerted('Emergency account created', envelope.account);
  await opens(await aliceOnLaptop());
  ok('a normal day: Alice signs in with Acme SSO and opens GitLab');

  step('2. The identity provider goes down');
  await stopIdp();
  let reached = true;
  try {
    await sso('alice');
  } catch {
    reached = false;
  }
  expect(!reached, 'single sign-on fails');
  ok('Alice cannot sign in: Acme SSO does not answer');
  const pw = new Client(h.app);
  await pw.get('/api/auth/session');
  expect(
    (await pw.post('/api/auth/login', { email: `admin@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).status >= 400,
    'password sign-in refused',
  );
  ok('the right password does not help either: password sign-in is off');

  step('3. An administrator opens the envelope');
  const em = new Client(h.app);
  await em.get('/api/auth/session');
  must(
    await em.post('/api/auth/emergency', {
      organization: envelope.organization,
      account: envelope.account,
      password: envelope.password,
      code: totp(envelope.totpSecret),
    }),
    'emergency sign-in',
  );
  ok('signed in to the console without the identity provider, for at most 60 minutes');
  await alerted('Emergency account used', envelope.account);
  if (opt.screens)
    await shots(em, [
      ['1-sign-in-page', '/login?error=idp_unreachable', 'not responding', true],
      ['2-emergency-sign-in', '/login/emergency', 'This raises an alert', true],
      ['3-emergency-session', '/admin', 'You are signed in with an emergency account'],
    ]);

  step('4. GitLab is needed to fix the outage');
  await refused(em, APP, 'EMERGENCY_ONLY');
  ok('an emergency session opens no apps by itself');
  must(
    await em.post(`/api/apps/${APP}/emergency`, {
      reason: 'Acme SSO is down, we need the deploy scripts',
      minutes: 60,
    }),
    'emergency mode',
  );
  await alerted('Emergency mode turned on', 'GitLab');
  await opens(em);
  ok('GitLab opens');
  await refused(em, 'app_wiki', 'EMERGENCY_ONLY');
  ok('every other app stays closed');
  if (opt.screens) await shots(em, [['4-emergency-mode', `/admin/apps/${APP}`, 'Emergency mode is on']]);

  step('5. The identity provider is back: clean up');
  await startIdp();
  const back = await signIn('admin');
  ok('Ada signs in with Acme SSO again');
  const status = (await back.get('/api/emergency-access')).body;
  expect(
    status.activeSessions.length === 1 && status.accounts[0].resealRequired,
    'one emergency session and an opened envelope',
  );
  must(await back.del(`/api/apps/${APP}/emergency`), 'end emergency mode');
  await alerted('Emergency mode ended', 'GitLab');
  must(await back.post(`/api/emergency-access/sessions/${status.activeSessions[0].id}/end`), 'end the session');
  expect(!(await em.get('/api/auth/session')).body.user, 'the emergency session is over');
  ok('the emergency session is over');
  const old = envelope;
  const re = await back.post(`/api/emergency-access/${old.id}/reseal`);
  must(re, 'reseal');
  envelope = { ...old, ...re.body };
  const again = new Client(h.app);
  await again.get('/api/auth/session');
  expect(
    (
      await again.post('/api/auth/emergency', {
        organization: old.organization,
        account: old.account,
        password: old.password,
        code: totp(old.totpSecret),
      })
    ).status === 401,
    'the old envelope is refused',
  );
  ok('resealed: new credentials, and the opened envelope no longer works');

  step('6. Another outage: the endpoint security (EDR) vendor is down, so every laptop looks unprotected');
  const edr = (up: boolean) =>
    asOwner(h!.db, (t) => t.query(`UPDATE devices SET edr_running = $1 WHERE id = 'dev_alice_mbp'`, [up]));
  await edr(false);
  const alice = await aliceOnLaptop();
  await refused(alice, APP, 'DEVICE_POSTURE_FAILED');
  ok('Alice is refused, although her laptop is fine');
  must(await back.post(`/api/apps/${APP}/emergency`, { reason: 'EDR vendor outage', minutes: 60 }), 'emergency mode');
  await opens(alice);
  ok('in emergency mode a registered laptop is enough for GitLab');
  await refused(alice, 'app_grafana', 'DEVICE_POSTURE_FAILED');
  ok('other apps keep the normal checks');
  await edr(true);
  must(await back.del(`/api/apps/${APP}/emergency`), 'end emergency mode');
  await opens(alice);
  ok('vendor back, emergency mode off: Alice works as usual');

  step('7. What the audit log kept');
  const rows = await h.db.query<{
    at: string;
    action: string;
    who: string;
    what: string | null;
    emergency: string | null;
    result: string;
  }>(
    `SELECT to_char(occurred_at, 'HH24:MI:SS') AS at, action, actor_label AS who, target_label AS what, details->>'emergency' AS emergency, result FROM audit_events
      WHERE action IN ('auth.break_glass', 'break_glass.created', 'break_glass.resealed') OR action LIKE 'app.emergency_mode%' OR details ? 'emergency' ORDER BY seq`,
  );
  for (const r of rows)
    console.log(
      `      ${r.at}  ${r.action.padEnd(28)} ${r.who}${r.what && r.what !== r.who ? ` → ${r.what}` : ''}${r.emergency ? ` (${r.emergency})` : ''}${r.result === 'failure' ? ' (refused)' : ''}`,
    );
  for (const a of [
    'auth.break_glass',
    'app.emergency_mode_started',
    'app.emergency_mode_ended',
    'break_glass.resealed',
  ])
    expect(
      rows.some((r) => r.action === a),
      `${a} in the audit log`,
    );
  expect(
    ['break_glass', 'relaxed_device'].every((e) => rows.some((r) => r.emergency === e)),
    'both kinds of emergency access in the audit log',
  );
  const chain = await back.get('/api/audit/verify');
  expect(chain.body.ok, 'an intact audit log');
  ok('the audit log is complete and untampered');

  if (opt.screens) await shots(undefined, [['5-alerts', CHAT, 'Emergency account used']]);
  console.log('\nThe outage is over and everything was checked.');
  if (opt.once) {
    await cleanup();
    process.exit(0);
  }
  stopJobs = startJobs(h.app.deps);
  interactive(() => envelope);
}

function interactive(envelope: () => Envelope) {
  console.log(`
Now try it yourself. The new envelope:`);
  show(envelope());
  console.log(`
  1. ${CONSOLE}  Continue with Acme SSO, as Ada (administrator) or Alice.
  2. Type  down  here: the identity provider stops. Sign out and try to sign in again.
     (Your browser cannot open Acme SSO. After 10 minutes DNB notices first and says so on the sign-in page.)
  3. On the sign-in page choose "Emergency sign-in". Type  code  here for the authentication code.
  4. ${CONSOLE}/admin/apps/${APP}  Turn on emergency mode, then open GitLab from the portal.
  5. ${CHAT}  The alerts, as they would look in Slack.
  6. Type  up  here, sign in as Ada, end emergency mode and reseal the account in Settings
     (that shows new credentials; "code" here only knows the old ones).

Commands: down, up, code, quit`);
  createInterface({ input: process.stdin }).on(
    'line',
    (line) =>
      void (async () => {
        const cmd = line.trim().toLowerCase();
        if (cmd === 'down') {
          if (idp.listening) await stopIdp();
          console.log('Acme SSO is down.');
        } else if (cmd === 'up') {
          if (!idp.listening) await startIdp();
          console.log('Acme SSO is up.');
        } else if (cmd === 'code')
          console.log(`${totp(envelope().totpSecret)}   (valid until the next half minute; each code works once)`);
        else if (cmd === 'quit') quit();
        else if (cmd) console.log('Commands: down, up, code, quit');
      })().catch((e: Error) => console.error(e.message)),
  );
}

/** Screenshots: [name, page, text to wait for, signed out?]. */
async function shots(as: Client | undefined, list: [string, string, string, boolean?][]) {
  const dir = resolve('test-results/demo-outage');
  mkdirSync(dir, { recursive: true });
  const { chromium } = await import('@playwright/test');
  const b = await chromium.launch();
  for (const [name, path, text, signedOut] of list) {
    const ctx = await b.newContext({ viewport: { width: 1280, height: 900 } });
    if (as && !signedOut) await ctx.addCookies([...as.cookies].map(([n, value]) => ({ name: n, value, url: CONSOLE })));
    const p = await ctx.newPage();
    await p.goto(path.startsWith('http') ? path : CONSOLE + path);
    await p.getByText(text).first().waitFor();
    await p.screenshot({ path: join(dir, `${name}.png`) });
    await ctx.close();
  }
  await b.close();
  ok(`screenshots in ${dir}`);
}

try {
  await main();
} catch (e) {
  console.error(`\nDemo failed: ${(e as Error).message}`);
  await cleanup();
  process.exit(1);
}
