/**
 * Demo: email, Slack and Teams notifications, end to end, on this machine only (`make demo-notifications`).
 *
 *   console  http://localhost:8080   the real API and console, demo data in memory
 *   email    http://localhost:8025   Mailpit (a mail catcher in Docker)
 *   chat     http://localhost:8026   stands in for Slack and Teams: shows what was posted
 *
 * It sets everything up through the API, causes real events and checks that every message arrives.
 *   --once              exit when done (otherwise it stays up until Ctrl-C, with the background jobs running)
 *   --screens           also save screenshots in test-results/demo/ (needs Playwright's browser)
 */
import { execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { existsSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { alertSweep, backupStateSweep } from '../../apps/api/src/services/alerts.ts';
import { connectorHealthSweep, startJobs } from '../../apps/api/src/services/jobs.ts';
import { Client, createHarness, DEMO_DOMAIN, DEMO_PASSWORD, FakeConnector, type Harness } from '../../tests/helpers/harness.ts';

const { values: opt } = parseArgs({ options: { once: { type: 'boolean', default: false }, screens: { type: 'boolean', default: false } } });
const CONSOLE = 'http://localhost:8080'; const MAIL = 'http://localhost:8025'; const CHAT = 'http://localhost:8026'; const MAILPIT = 'dnb-demo-mailpit';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const DOCKER = ['/usr/bin/docker', '/usr/local/bin/docker', '/opt/homebrew/bin/docker', '/snap/bin/docker'].find((p) => existsSync(p));
function docker(...a: string[]) {
  if (!DOCKER) throw new Error('This demo needs Docker.');
  return execFileSync(DOCKER, a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}
const quietly = (f: () => unknown) => { try { f(); } catch { /* already gone */ } };

// ---- A page that shows what Slack and Teams would have received ----
interface Post { app: 'Slack' | 'Teams'; at: string; title: string; intro: string; items: string[]; button: string }
const posts: Post[] = [];
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
function read(app: Post['app'], b: any): Post {
  const at = new Date().toISOString().slice(11, 19);
  if (app === 'Slack') {
    const of = (t: string) => b.blocks.filter((x: any) => x.type === t);
    return { app, at, title: of('header')[0].text.text, intro: of('context')[0].elements[0].text, items: of('section').map((x: any) => x.text.text), button: of('actions')[0].elements[0].text.text };
  }
  const c = b.attachments[0].content; const text = (x: any): string => x.inlines[0].text;
  return { app, at, title: text(c.body[0]), intro: text(c.body[1]), items: c.body.slice(2).map((x: any) => x.items.map(text).join('\n')), button: c.actions[0].title };
}
const page = () => `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>Slack and Teams (demo)</title>
<style>body{font:14px/1.5 system-ui,sans-serif;margin:0;padding:24px;background:#f1f5f9;color:#0f172a}.cols{display:grid;grid-template-columns:1fr 1fr;gap:24px;max-width:1100px;margin:auto}
h2{font-size:15px}article{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:14px 16px;margin-bottom:14px}article h3{margin:0;font-size:15px}small{color:#64748b}p{white-space:pre-line;margin:8px 0;border-left:3px solid #4f46e5;padding-left:10px}span{display:inline-block;border:1px solid #cbd5e1;border-radius:6px;padding:3px 10px}</style>
<div class="cols">${(['Slack', 'Teams'] as const).map((a) => `<section><h2>${a} channel</h2>${posts.filter((p) => p.app === a).reverse().map((p) => `<article><h3>${esc(p.title)}</h3><small>${esc(p.intro)} ${p.at}</small>${p.items.map((i) => `<p>${esc(i)}</p>`).join('')}<span>${esc(p.button)}</span></article>`).join('') || '<small>Nothing yet</small>'}</section>`).join('')}</div>`;
const chat = createServer((req, res) => {
  if (req.method !== 'POST') { res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); res.end(page()); return; }
  let raw = ''; req.on('data', (d) => (raw += d));
  req.on('end', () => { posts.push(read(req.url === '/slack' ? 'Slack' : 'Teams', JSON.parse(raw))); res.writeHead(200); res.end('ok'); });
});

// ---- Mailpit ----
interface Mail { ID: string; Subject: string; To: { Address: string }[] }
const mails = async (): Promise<Mail[]> => (await (await fetch(`${MAIL}/api/v1/messages?limit=100`)).json() as { messages: Mail[] }).messages;
async function waitFor<T>(what: string, f: () => Promise<T | undefined> | T | undefined, seconds = 20): Promise<T> {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(200)) { try { const v = await f(); if (v) return v; } catch { /* not up yet */ } }
  throw new Error(`${what}: nothing after ${seconds} s`);
}
const mailpitUp = () => waitFor('Mailpit', async () => (await fetch(`${MAIL}/readyz`)).ok);

let h: Harness | undefined; let stopJobs: (() => void) | undefined; let closing = false;
async function cleanup() {
  if (closing) return; closing = true;
  stopJobs?.(); quietly(() => docker('rm', '-f', MAILPIT)); chat.closeAllConnections(); chat.close(); await h?.close().catch(() => undefined);
}
for (const s of ['SIGINT', 'SIGTERM'] as const) process.on(s, () => void cleanup().then(() => process.exit(0)));

const step = (t: string) => console.log(`\n${t}`); const ok = (t: string) => console.log(`  ok  ${t}`);
function must(r: { status: number; text: string }, what: string) { if (r.status >= 300) throw new Error(`${what}: HTTP ${r.status} ${r.text.slice(0, 300)}`); }
/** Deliver now: the demo does not sit out the pauses between messages. */
async function deliver() { await h!.db.query(`UPDATE alert_channels SET next_attempt_at = now()`); await alertSweep(h!.app.deps); }
/** Wait until the alert has arrived by email, in Slack and in Teams. */
async function arrives(title: string, detail: string) {
  await deliver();
  await waitFor(`email "${title}"`, async () => (await mails()).find((m) => m.Subject.includes(title)));
  for (const app of ['Slack', 'Teams'] as const) await waitFor(`${app} "${title}"`, () => posts.find((p) => p.app === app && p.title.includes(title) && p.items.join().includes(detail)));
  ok(`"${title}" arrived by email, in Slack and in Teams`);
}

async function main() {
  const webDist = resolve('apps/web/dist');
  if (!existsSync(join(webDist, 'index.html'))) throw new Error('Build the console first: npm run build -w @dnb/web');
  step('Starting the mail catcher, the chat page and DNB');
  quietly(() => docker('rm', '-f', MAILPIT));
  docker('run', '-d', '--name', MAILPIT, '-p', '127.0.0.1:1025:1025', '-p', '127.0.0.1:8025:8025', 'axllent/mailpit:v1.34.1', '--database', '/mail.db');
  await mailpitUp(); await new Promise<void>((r, x) => { chat.once('error', x); chat.listen(8026, '127.0.0.1', r); });
  h = await createHarness({ publicUrl: CONSOLE, webOrigin: CONSOLE, webDist, smtpAllowedHosts: ['localhost:1025'], allowPrivateIdpUrls: true, backupMaxAgeHours: 26 });
  await h.app.listen({ port: 8080, host: '127.0.0.1' });
  const admin = new Client(h.app); await admin.login('admin'); ok(`console ${CONSOLE}`);

  step('1. Set up email, a Slack channel and a Teams channel');
  must(await admin.put('/api/settings/email', { host: 'localhost', port: 1025, security: 'none', fromAddress: 'access@acme.test', fromName: 'Acme IT' }), 'mail server');
  must(await admin.post('/api/settings/alert-channels', { kind: 'slack', name: '#security-alerts', url: `${CHAT}/slack` }), 'Slack channel');
  must(await admin.post('/api/settings/alert-channels', { kind: 'teams', name: 'IT operations', url: `${CHAT}/teams` }), 'Teams channel');
  const test = await admin.post('/api/settings/email/test'); if (!test.body.ok) throw new Error(test.body.message); ok('test email sent');

  step('2. Invite a colleague');
  const invite = await admin.post('/api/users/invite', { email: 'erin@acme.test', displayName: 'Erin Example' }); must(invite, 'invitation');
  await waitFor('invitation email', async () => (await mails()).find((m) => m.To[0]?.Address === 'erin@acme.test')); ok('invitation emailed to erin@acme.test');

  step('3. An application owner asks for a policy');
  const carol = new Client(h.app); await carol.login('carol');
  const owned = await h.db.one<{ id: string }>(`SELECT id FROM applications WHERE owner_user_id = (SELECT id FROM users WHERE email = $1) LIMIT 1`, [`carol@${DEMO_DOMAIN}`]);
  must(await carol.post('/api/policies/requests', { name: 'Contractors until March', effect: 'allow', subjects: { everyone: true }, targets: { applications: [owned!.id] } }), 'policy request');
  await arrives('Policy request waiting for approval', 'Contractors until March');

  step('4. Someone guesses Bob\'s password');
  const guesser = new Client(h.app); await guesser.get('/api/auth/session');
  for (let i = 0; i < 5; i++) await guesser.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: `guess-${i}` });
  await arrives('Account locked', `bob@${DEMO_DOMAIN}`);

  step('5. A connector goes down');
  const fc = new FakeConnector(h.app); await fc.register(h.enrollmentToken); await fc.heartbeat();
  await h.db.query(`UPDATE connectors SET last_heartbeat_at = now() - interval '10 minutes' WHERE name = 'test-connector'`); await connectorHealthSweep(h.app.deps);
  await arrives('Connector offline', 'test-connector');

  step('6. Single sign-on is down: an emergency account is used while the mail server is down too');
  const bg = await admin.post('/api/emergency-access', { label: 'Office safe' }); must(bg, 'emergency account'); await deliver();
  docker('stop', MAILPIT);
  const em = new Client(h.app); await em.get('/api/auth/session');
  must(await em.post('/api/auth/emergency', { organization: bg.body.organization, account: bg.body.account, password: bg.body.password, code: totp(bg.body.totpSecret) }), 'emergency sign-in');
  await deliver();
  await waitFor('Slack alert', () => posts.find((p) => p.app === 'Slack' && p.title.startsWith('Emergency account used'))); ok('Slack and Teams got it at once; email waits');
  docker('start', MAILPIT); await mailpitUp();
  await arrives('Emergency account used', bg.body.account); ok('the email was sent as soon as the mail server was back');

  step('7. A backup fails');
  await asOwner(h.db, (t) => t.query(`INSERT INTO backup_runs (started_at, ok, error) VALUES (now(), false, 'upload to bucket failed')`)); await backupStateSweep(h.app.deps);
  await arrives('Database backup failed', 'The last scheduled backup failed');

  if (opt.screens) await screenshots(resolve('test-results/demo'));
  console.log(`\nEverything arrived.\n  Email:            ${MAIL}\n  Slack and Teams:  ${CHAT}\n  Console:          ${CONSOLE}/admin/settings   (admin@${DEMO_DOMAIN} / ${DEMO_PASSWORD}; the sign-in page can fetch the demo code)`);
  if (opt.once) { await cleanup(); process.exit(0); }
  stopJobs = startJobs(h.app.deps);
  console.log('\nTry it yourself: lock an account, turn on emergency mode for an app, invite someone. Ctrl-C stops everything.');
}

async function screenshots(dir: string) {
  mkdirSync(dir, { recursive: true });
  const { chromium } = await import('@playwright/test'); const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1280, height: 900 } });
  const shot = (name: string, fullPage = false) => p.screenshot({ path: join(dir, `${name}.png`), fullPage });
  await p.goto(MAIL); await p.getByText('Emergency account used').first().waitFor(); await shot('1-inbox');
  const alert = (await mails()).find((m) => m.Subject.includes('Emergency account used'))!;
  await p.setContent((await (await fetch(`${MAIL}/api/v1/message/${alert.ID}`)).json() as { HTML: string }).HTML); await p.setViewportSize({ width: 680, height: 420 }); await shot('2-alert-email', true);
  await p.setViewportSize({ width: 1280, height: 900 }); await p.goto(CHAT); await shot('3-slack-and-teams', true);
  await p.goto(`${CONSOLE}/login`); await p.getByLabel('Work email').fill(`admin@${DEMO_DOMAIN}`); await p.getByLabel('Password').fill(DEMO_PASSWORD); await p.getByRole('button', { name: 'Sign in', exact: true }).click();
  await p.getByRole('button', { name: 'Fetch demo code' }).click(); await p.getByRole('button', { name: 'Verify', exact: true }).click(); await p.waitForURL(/\/admin/);
  await p.goto(`${CONSOLE}/admin/settings`); const card = p.locator('#alert-channels'); await card.getByText('#security-alerts').first().waitFor();
  await card.screenshot({ path: join(dir, '4-settings-channels.png') }); await p.locator('#email').screenshot({ path: join(dir, '5-settings-email.png') }); await p.locator('#alerts').screenshot({ path: join(dir, '6-settings-alerts.png') });
  await b.close(); ok(`screenshots in ${dir}`);
}

try { await main(); } catch (e) { console.error(`\nDemo failed: ${(e as Error).message}`); await cleanup(); process.exit(1); }
