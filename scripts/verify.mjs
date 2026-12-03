/**
 * Everything that has to pass before a commit, in one command: make verify   (with Sonar: make verify SONAR=1)
 *
 * Nothing is done twice (Sonar's coverage comes from the PostgreSQL and console runs; images are built once), and steps
 * that mostly wait run next to the ones that compute. Each lane runs one step at a time:
 *   suites   lint → backend on PostgreSQL + coverage → console + coverage → backend in memory → API docs, audit → Sonar
 *   docker   images → backup, diagnostics and upgrade drills
 *   browser  browser tests → Keycloak → demos            (they share ports 8080, 8025-8027, so never at the same time)
 * With fewer than 4 CPUs the browser steps follow the docker ones: three lanes there only slow each other down, until
 * tests run out of time.
 *
 *   --only=<name,...>   just these steps (and what they need)
 * Logs: .verify/<step>.log. The PostgreSQL server is a throwaway container, unless DNB_TEST_PG_URL is set.
 * Stops and removes only what it started.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createWriteStream, existsSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { availableParallelism, homedir } from 'node:os';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..'); const LOGS = join(ROOT, '.verify'); const PG = `dnb-verify-pg-${process.pid}`;
const args = process.argv.slice(2); const sonar = args.includes('--sonar');
const only = args.find((a) => a.startsWith('--only='))?.slice(7).split(',');
const browserLibs = join(homedir(), '.local/pwlibs/env.sh'); const libs = existsSync(browserLibs) ? `. ${browserLibs}; ` : '';
const tsx = 'node --import tsx';

/** name, lane, command, what must have passed before */
const steps = [
  { name: 'lint', lane: 'suites', run: 'npm run -s lint' },   // also builds the console, which the browser lane serves
  { name: 'postgres', lane: 'suites', run: 'npm test -- --coverage', postgres: true },
  { name: 'console', lane: 'suites', run: 'npm test -w @dnb/web -- --coverage' },
  { name: 'backend', lane: 'suites', run: 'env -u DNB_TEST_PG_URL npm test' },
  { name: 'api-docs', lane: 'suites', run: 'h=$(sha256sum docs/api.md); npx tsx scripts/gen-api-docs.ts; [ "$h" = "$(sha256sum docs/api.md)" ] || { echo "docs/api.md was out of date: it is regenerated now"; exit 1; }' },
  { name: 'audit', lane: 'suites', run: 'npm audit --omit=dev --audit-level=high' },
  ...(sonar ? [{ name: 'sonar', lane: 'suites', run: 'SONAR_SKIP_COVERAGE=1 scripts/sonar-check.sh', needs: ['postgres', 'console'] }] : []),
  { name: 'browser', lane: 'browser', run: `${libs}npx playwright test`, needs: ['lint'] },
  { name: 'keycloak', lane: 'browser', run: `${libs}${tsx} tools/keycloak/check.ts`, needs: ['lint'] },
  { name: 'demo-outage', lane: 'browser', run: `${tsx} tools/demo/outage.ts --once`, needs: ['lint'] },
  { name: 'demo-notifications', lane: 'browser', run: `${tsx} tools/demo/notifications.ts --once`, needs: ['lint'] },
  { name: 'images', lane: 'docker', run: 'set -e; for i in api connector backup; do docker build -q -f infra/docker/$i.Dockerfile -t dnb-$i:local .; done' },
  { name: 'backup-drill', lane: 'docker', run: 'scripts/backup-drill.sh', needs: ['images'] },
  { name: 'diagnostics-drill', lane: 'docker', run: 'scripts/diagnostics-drill.sh', needs: ['images'] },
  { name: 'upgrade-drill', lane: 'docker', run: `${tsx} tools/upgrade/drill.ts`, needs: ['images'] },
];
const byName = new Map(steps.map((s) => [s.name, s]));
const wanted = new Set();
const want = (n) => { const s = byName.get(n); if (!s) { console.error(`No step "${n}". Steps: ${steps.map((x) => x.name).join(', ')}`); process.exit(2); } wanted.add(n); for (const d of s.needs ?? []) want(d); };
(only ?? steps.map((s) => s.name)).forEach(want);

const seconds = (ms) => `${Math.floor(ms / 60_000)}:${String(Math.round(ms / 1000) % 60).padStart(2, '0')}`;
const running = new Set(); let stopping = false;
/** Each step is its own process group, so stopping it also stops what it started. */
const run = (command, log, env = {}) => new Promise((done) => {
  const out = createWriteStream(log); const p = spawn('/bin/bash', ['-c', command], { cwd: ROOT, env: { ...process.env, ...env }, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  running.add(p); p.stdout.pipe(out, { end: false }); p.stderr.pipe(out, { end: false });
  p.on('close', (code) => { running.delete(p); out.end(() => done(code ?? 1)); });
});
const DOCKER = ['/usr/bin/docker', '/usr/local/bin/docker', '/opt/homebrew/bin/docker', '/snap/bin/docker'].find((p) => existsSync(p));
const docker = (...a) => (DOCKER ? spawnSync(DOCKER, a, { encoding: 'utf8' }) : { status: 1, stdout: '', stderr: 'Docker is needed' });

async function postgresUrl() {
  if (process.env.DNB_TEST_PG_URL) return process.env.DNB_TEST_PG_URL;
  const r = docker('run', '-d', '--rm', '--name', PG, '-p', '127.0.0.1::5432', '--tmpfs', '/var/lib/postgresql/data', '-e', 'POSTGRES_HOST_AUTH_METHOD=trust', 'postgres:16-alpine', '-c', 'fsync=off', '-c', 'full_page_writes=off', '-c', 'max_connections=300');
  if (r.status !== 0) throw new Error(`PostgreSQL container: ${r.stderr}`);
  const port = docker('port', PG, '5432/tcp').stdout.trim().split('\n')[0].split(':').at(-1);
  for (let i = 0; i < 60; i++) {   // over TCP: while it initialises itself it listens only on its socket
    if (docker('exec', PG, 'pg_isready', '-h', '127.0.0.1', '-U', 'postgres').status === 0) return `postgres://postgres@127.0.0.1:${port}/postgres`;
    await new Promise((r2) => setTimeout(r2, 500));
  }
  throw new Error('PostgreSQL did not start');
}
const dropPostgres = () => docker('rm', '-f', '-v', PG);

const results = new Map(); const settled = new Map(); const settle = new Map();
for (const n of wanted) settled.set(n, new Promise((r) => settle.set(n, r)));
/** The line that says what was checked: "Tests 582 passed", "17 passed (2.2m)", "… PASSED". */
const summary = (text) => text.split('\n').map((l) => l.trim()).filter((l) => /^Tests\s|^\d+ passed|PASSED|^found \d+ vuln|^Quality gate|^New issues/.test(l)).slice(-2).join(', ');

async function step(s) {
  const needs = await Promise.all((s.needs ?? []).map((n) => settled.get(n)));
  let r = { state: 'skipped', ms: 0, note: `needs ${(s.needs ?? []).join(', ')}` };
  if (!stopping && needs.every((x) => x.state === 'passed')) {
    const start = Date.now(); const log = join(LOGS, `${s.name}.log`); console.log(`start   ${s.name}`);
    let code = 1;
    try { code = await run(s.run, log, s.postgres ? { DNB_TEST_PG_URL: await postgresUrl() } : {}); } catch (e) { console.error(`${s.name}: ${e.message}`); }
    if (s.postgres) dropPostgres();
    r = { state: code === 0 ? 'passed' : 'FAILED', ms: Date.now() - start, note: existsSync(log) ? summary(readFileSync(log, 'utf8').replace(/\x1b\[[0-9;]*m/g, '')) : '' };
  }
  results.set(s.name, r); settle.get(s.name)(r);
  console.log(`${r.state.padEnd(7)} ${s.name}${r.ms ? ` (${seconds(r.ms)})` : ''}`);
}

function stop() {
  if (stopping) return; stopping = true; console.error('\nStopping...');
  for (const p of running) { try { process.kill(-p.pid, 'SIGTERM'); } catch { /* already gone */ } }   // the drills clean up after themselves
}
process.on('SIGINT', stop); process.on('SIGTERM', stop);

rmSync(LOGS, { recursive: true, force: true }); mkdirSync(LOGS);
const begin = Date.now();
const lanes = availableParallelism() >= 4 ? [['suites'], ['docker'], ['browser']] : [['suites'], ['docker', 'browser']];
const inLane = (names) => names.flatMap((n) => steps.filter((s) => s.lane === n && wanted.has(s.name)));
await Promise.all(lanes.map(async (names) => { for (const s of inLane(names)) await step(s); }));

console.log(`\n${'Step'.padEnd(20)}${'Result'.padEnd(9)}${'Time'.padEnd(7)}`);
for (const s of steps.filter((x) => wanted.has(x.name))) { const r = results.get(s.name); console.log(`${s.name.padEnd(20)}${r.state.padEnd(9)}${(r.ms ? seconds(r.ms) : '').padEnd(7)}${r.note}`); }
const failed = [...results].filter(([, r]) => r.state !== 'passed').map(([n]) => n);
for (const n of failed) { const f = join(LOGS, `${n}.log`); if (existsSync(f)) console.log(`\n--- .verify/${n}.log (end)\n${readFileSync(f, 'utf8').split('\n').slice(-25).join('\n')}`); }
console.log(`\n${failed.length ? `NOT PASSED: ${failed.join(', ')}` : 'Everything passed'} in ${seconds(Date.now() - begin)}${sonar ? '' : ' (without Sonar)'}`);
process.exit(failed.length ? 1 : 0);
