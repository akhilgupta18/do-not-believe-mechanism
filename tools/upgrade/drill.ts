/**
 * Upgrade drill (CI and `make upgrade-drill`): the previous release and this code, side by side on one PostgreSQL.
 * This is what a rolling upgrade does, and what makes going back possible.
 *
 *   1. The previous release runs with real connectors, signed-in people and an open app.
 *   2. This version starts next to it and migrates the database, while people keep working. No request may fail.
 *   3. Both run for a while: sessions, changes, revocation, connectors and the audit log work across versions.
 *   4. The old one stops; everyone carries on.
 *   5. Back again: the previous release starts on the upgraded database and works, also with the newer connector.
 *
 * Images: DNB_API_IMAGE / DNB_CONNECTOR_IMAGE (default dnb-api:local, dnb-connector:local). The previous release is built
 * from its git tag (DNB_PREVIOUS=<tag or commit> chooses another one; before the second release there is none, and the drill says so).
 */
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { request } from 'node:http';
import { resolve } from 'node:path';
import pg from 'pg';
import { migrationFiles } from '../../apps/api/src/db/index.ts';
import { Client, DEMO_DOMAIN } from '../../tests/helpers/harness.ts';
import { must, ok, sleep, step, waitFor } from '../demo/lib.ts';

const find = (names: string[]) => names.find((p) => existsSync(p));
const DOCKER = find(['/usr/bin/docker', '/usr/local/bin/docker', '/opt/homebrew/bin/docker', '/snap/bin/docker']);
const GIT = find(['/usr/bin/git', '/usr/local/bin/git', '/opt/homebrew/bin/git']);
const run = (cmd: string | undefined, args: string[], input?: Buffer) => {
  if (!cmd) throw new Error('This drill needs Docker and git.');
  return execFileSync(cmd, args, { input, maxBuffer: 2 ** 30, stdio: [input ? 'pipe' : 'ignore', 'pipe', 'pipe'] });
};
const docker = (...a: string[]) => run(DOCKER, a).toString().trim();
const quietly = (f: () => unknown) => { try { f(); } catch { /* already gone */ } };
const expect = (cond: unknown, what: string) => { if (!cond) throw new Error(`expected: ${what}`); };

const P = `dnb-upgrade-${process.pid}`; const NEW_API = process.env.DNB_API_IMAGE ?? 'dnb-api:local'; const NEW_CONNECTOR = process.env.DNB_CONNECTOR_IMAGE ?? 'dnb-connector:local';
const PW = randomBytes(12).toString('hex'); const KEY = randomBytes(32).toString('base64');
const started: string[] = []; let db: pg.Pool | undefined; let traffic: Traffic | undefined;

function previousRelease(): string | undefined {
  if (process.env.DNB_PREVIOUS) return process.env.DNB_PREVIOUS;
  const here = run(GIT, ['tag', '--points-at', 'HEAD']).toString().split('\n');   // releasing: the tag being built is not the previous one
  return run(GIT, ['tag', '--list', 'v*', '--sort=-v:refname']).toString().split('\n').find((t) => /^v\d+\.\d+\.\d+$/.test(t) && !here.includes(t));
}
function buildPrevious(tag: string): { api: string; connector: string } {
  const out = { api: `dnb-api:${tag}`, connector: `dnb-connector:${tag}` };
  const source = run(GIT, ['archive', '--format=tar', tag]);
  for (const [name, image] of Object.entries(out)) run(DOCKER, ['build', '-q', '-f', `infra/docker/${name}.Dockerfile`, '-t', image, '-'], source);
  return out;
}

function container(name: string, args: string[], image: string, cmd: string[] = []) { started.push(`${P}-${name}`); docker('run', '-d', '--name', `${P}-${name}`, '--network', P, ...args, image, ...cmd); }
const port = (name: string, inner: number) => Number(docker('port', `${P}-${name}`, `${inner}/tcp`).split('\n')[0]!.split(':').at(-1));

/** One API replica, reached over HTTP; looks like the in-process app to the test client. */
class Replica {
  readonly name: string; private at = 0;
  constructor(name: string) { this.name = name; }
  async start(image: string) {
    container(this.name, ['-p', '127.0.0.1::8080', '-e', 'NODE_ENV=development', '-e', 'DNB_DEMO_MODE=true', '-e', `DATABASE_URL=postgres://dnb:${PW}@${P}-pg:5432/dnb`, '-e', `DNB_ENCRYPTION_KEY=${KEY}`,
      '-e', 'PUBLIC_URL=http://localhost:8080', '-e', 'WEB_ORIGIN=http://localhost:8080', '-e', `DNB_INTERNAL_URL=http://${P}-${this.name}:8080`, '-e', 'DNB_REVERIFY_SECONDS=0', '-e', 'DNB_SESSION_RATE_PER_MINUTE=100000'], image);
    this.at = port(this.name, 8080);
    await waitFor(`${this.name} ready`, async () => (await this.inject({ method: 'GET', url: '/readyz' })).statusCode === 200, 90).catch((e) => { throw new Error(`${(e as Error).message}\n${docker('logs', '--tail', '20', `${P}-${this.name}`)}`); });
    return this;
  }
  stop() { docker('stop', '-t', '15', `${P}-${this.name}`); docker('rm', `${P}-${this.name}`); }
  inject = (o: { method: string; url: string; payload?: unknown; headers?: Record<string, string> }) => new Promise<{ statusCode: number; body: string; headers: Record<string, string | string[] | undefined>; json: () => any }>((done, fail) => {
    const body = o.payload === undefined ? undefined : JSON.stringify(o.payload);
    const req = request({ host: '127.0.0.1', port: this.at, method: o.method, path: o.url, agent: false, timeout: 20_000, headers: { host: 'localhost:8080', ...(body ? { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } : {}), ...o.headers } }, (res) => {
      const chunks: Buffer[] = []; res.on('data', (c: Buffer) => chunks.push(c)); res.on('error', fail);
      res.on('end', () => { const text = Buffer.concat(chunks).toString(); done({ statusCode: res.statusCode ?? 0, body: text, headers: res.headers, json: () => JSON.parse(text) }); });
    });
    req.on('timeout', () => req.destroy(new Error('timeout'))); req.on('error', fail); req.end(body);
  });
  get deps() { return { db: { query: (sql: string, params: unknown[]) => db!.query(sql, params) } }; }
}
/** A browser: its cookies work on every replica, as behind a load balancer. */
class Person {
  private cookies = new Map<string, string>();
  on(r: Replica) { const c = new Client(r as never); c.cookies = this.cookies; return c; }
}
async function person(r: Replica, name: string) { const p = new Person(); await p.on(r).login(name); if (name === 'alice') must(await p.on(r).post('/api/portal/devices/dev_alice_mbp/use-demo'), 'laptop'); return p; }

/** People at work: one session check, one private app and one write, again and again, on every replica that takes traffic. */
class Traffic {
  replicas: Replica[]; requests = 0; failures: string[] = []; private on = true; private loop?: Promise<void>; private alice: Person;
  constructor(alice: Person, replicas: Replica[]) { this.alice = alice; this.replicas = replicas; }
  start() { this.loop = this.work(); return this; }
  private async work() {
    while (this.on) {
      for (const r of [...this.replicas]) {
        for (const [what, f, good] of [
          ['session', () => this.alice.on(r).get('/api/auth/session'), 200], ['open app', () => this.alice.on(r).appReq('gitlab', 'GET', '/'), 200], ['write', () => this.alice.on(r).post('/api/portal/apps/app_gitlab/access'), 201],
        ] as const) {
          this.requests++;
          try { const x = await f(); if (x.status !== good) this.failures.push(`${what} on ${r.name}: HTTP ${x.status} ${x.text.slice(0, 200)}`); } catch (e) { this.failures.push(`${what} on ${r.name}: ${(e as Error).message}`); }
        }
      }
      await sleep(50);
    }
  }
  check(when: string) { expect(this.requests > 20, `traffic ${when} (${this.requests} requests)`); expect(!this.failures.length, `no failed request ${when}, got ${this.failures.length} of ${this.requests}:\n${this.failures.slice(0, 5).join('\n')}`); ok(`${this.requests} requests ${when}, none failed`); this.requests = 0; }
  async stop() { this.on = false; await this.loop; }
}

async function connector(name: string, image: string, api: Replica, admin: Client) {
  const t = await admin.post('/api/connector-groups/cg_hq/enrollment-token', {}); must(t, 'enrollment token');
  container(name, ['-e', `DNB_CONTROL_PLANE_URL=http://${P}-${api.name}:8080`, '-e', 'DNB_ALLOW_INSECURE_CONTROL_PLANE=true', '-e', `DNB_ENROLLMENT_TOKEN=${t.body.token}`, '-e', `DNB_CONNECTOR_NAME=${name}`], image, ['node', 'apps/connector/src/cli.ts', '--demo']);
  await waitFor(`${name} healthy`, async () => (await db!.query(`SELECT 1 FROM connectors WHERE name = $1 AND status = 'healthy'`, [name])).rowCount, 40);
}
const opens = async (c: Client, where: string) => { const { page, launch } = await c.openApp('app_gitlab'); expect(page?.status === 200, `GitLab opens ${where}, got ${(page ?? launch).status} ${(page ?? launch).text.slice(0, 200)}`); };
const intact = async (c: Client, where: string) => { const r = await c.get('/api/audit/verify'); expect(r.body?.ok, `an intact audit log ${where}, got ${r.text.slice(0, 300)}`); };

async function main() {
  const tag = previousRelease();
  if (!tag) { console.log('SKIPPED: there is no earlier release to upgrade from (if there is one, run git fetch --tags). Nothing PASSED or failed.'); return; }
  step(`Building the previous release (${tag}) from its tag`); const old = buildPrevious(tag); ok(`${old.api}, ${old.connector}`);

  step(`1. ${tag} at work`);
  docker('network', 'create', P);
  container('pg', ['-p', '127.0.0.1::5432', '-e', 'POSTGRES_USER=postgres', '-e', `POSTGRES_PASSWORD=${PW}`, '-e', 'POSTGRES_DB=postgres', '-e', `DNB_DB_PASSWORD=${PW}`, '-v', `${resolve('infra/single-server/postgres-init.sh')}:/docker-entrypoint-initdb.d/10-dnb.sh:ro`], 'postgres:16-alpine');
  db = new pg.Pool({ host: '127.0.0.1', port: port('pg', 5432), user: 'postgres', password: PW, database: 'dnb' }); db.on('error', () => undefined);
  await waitFor('PostgreSQL', async () => (await db!.query('SELECT 1')).rowCount, 60);
  const a = await new Replica('old').start(old.api); const ada = await person(a, 'admin');
  await connector('connector-old', old.connector, a, ada.on(a));
  const alice = await person(a, 'alice'); await opens(alice.on(a), 'before the upgrade');
  const before = (await db.query(`SELECT name FROM schema_migrations`)).rowCount; ok(`people are signed in and GitLab is open; ${before} migrations`);

  step('2. The new version starts next to it and migrates the database');
  traffic = new Traffic(alice, [a]).start();
  const b = await new Replica('new').start(NEW_API);
  const after = (await db.query<{ name: string }>(`SELECT name FROM schema_migrations`)).rows.map((r) => r.name); expect(migrationFiles().every((f) => after.includes(f)), 'all migrations applied'); ok(`${after.length - before!} new migrations applied`);
  await sleep(1500); traffic.check('on the old version during the migration');

  step('3. Both versions at once');
  await opens(alice.on(b), 'on the new version, through the connector held by the old one'); traffic.replicas.push(b); ok('a session from the old version works on the new one, and the app opens through the old replica\'s connector');
  const carol = await person(b, 'carol'); expect((await carol.on(a).get('/api/auth/session')).body.user?.email === `carol@${DEMO_DOMAIN}`, 'a session from the new version on the old one'); ok('and the other way round');
  for (const [from, to] of [[a, b], [b, a]] as const) {
    const email = `${from.name}@upgrade.example`; must(await ada.on(from).post('/api/users/invite', { email, displayName: `From ${from.name}` }), `invitation on ${from.name}`);
    expect((await ada.on(to).get('/api/users?limit=200')).body.items.some((u: { email: string }) => u.email === email), `${email} visible on ${to.name}`);
    const g = await ada.on(from).post('/api/groups', { name: `Group from ${from.name}` }); must(g, 'group');
    must(await ada.on(from).post('/api/policies', { name: `Policy from ${from.name}`, effect: 'allow', priority: 500, subjects: { groups: [g.body.id] }, targets: { applications: ['app_wiki'] }, conditions: { minAuthStrength: 'mfa' } }), 'policy');
    expect((await ada.on(to).get('/api/policies')).text.includes(`Policy from ${from.name}`), `the policy on ${to.name}`);
  } ok('users, groups and policies written by one version are read by the other');
  for (const [from, to] of [[a, b], [b, a]] as const) {
    const erin = await person(to, 'erin'); must(await ada.on(from).post('/api/users/usr_erin/revoke-sessions'), 'revoke');
    await waitFor(`sign-out on ${to.name}`, async () => !(await erin.on(to).get('/api/auth/session')).body.user, 10);
  } ok('a session revoked on one version ends on the other within seconds');
  await connector('connector-new', NEW_CONNECTOR, b, ada.on(b)); docker('stop', '-t', '5', `${P}-connector-old`);
  await waitFor('the old connector to be seen offline', async () => (await db!.query(`SELECT 1 FROM connectors WHERE name = 'connector-old' AND status = 'offline'`)).rowCount, 90).catch(() => undefined);
  traffic.failures = traffic.failures.filter((f) => !f.startsWith('open app'));   // we pulled the only other connector: those requests may fail
  await waitFor('GitLab on the old version through the new replica\'s connector', async () => (await alice.on(a).appReq('gitlab', 'GET', '/')).status === 200, 60); traffic.failures = traffic.failures.filter((f) => !f.startsWith('open app'));
  await opens(alice.on(a), 'on the old version, through the connector held by the new one'); ok('connectors of both versions serve both');
  docker('start', `${P}-connector-old`); await waitFor('the old connector back', async () => (await db!.query(`SELECT 1 FROM connectors WHERE name = 'connector-old' AND status = 'healthy'`)).rowCount, 60);
  await sleep(1500); traffic.check('with both versions'); await intact(ada.on(a), 'on the old version'); await intact(ada.on(b), 'on the new version'); ok('both append to one audit log, and both find it intact');

  step('4. The old version stops');
  traffic.replicas = [b]; await sleep(500); a.stop();
  await waitFor('connectors on the new version', async () => (await alice.on(b).appReq('gitlab', 'GET', '/')).status === 200, 60); await sleep(1500); traffic.check('on the new version'); await opens(alice.on(b), 'after the upgrade');
  await traffic.stop();

  step(`5. Back to ${tag}, on the upgraded database`);
  b.stop();
  const c = await new Replica('back').start(old.api); docker('rm', '-f', `${P}-connector-new`);
  await connector('connector-newer', NEW_CONNECTOR, c, (await person(c, 'admin')).on(c));
  expect((await ada.on(c).get('/api/auth/session')).body.user, 'people are still signed in'); await opens(alice.on(c), 'after going back'); await intact(ada.on(c), 'after going back');
  expect((await ada.on(c).get('/api/users?limit=200')).body.items.some((u: { email: string }) => u.email === 'new@upgrade.example'), 'changes made on the new version are still there'); ok('it starts, people are still signed in, GitLab opens through the newer connector, nothing is lost');
  console.log(`\nUpgrade drill PASSED: ${tag} and this version work on one database, forwards and back.`);
}

let failed = false;
try { await main(); } catch (e) { failed = true; console.error(`\nUpgrade drill FAILED: ${(e as Error).message}`); for (const n of ['old', 'new', 'back']) quietly(() => console.error(`--- ${n}\n${docker('logs', '--tail', '25', `${P}-${n}`)}`)); }
await traffic?.stop().catch(() => undefined); await db?.end().catch(() => undefined);
for (const n of started) quietly(() => docker('rm', '-f', '-v', n)); quietly(() => docker('network', 'rm', P));
process.exit(failed ? 1 : 0);
