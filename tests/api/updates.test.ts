import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  affects,
  assess,
  compareVersions,
  openReleases,
  RELEASE_KEYS,
  signReleases,
  sourceSchema,
} from '../../apps/api/src/lib/releases.ts';
import { diagnose } from '../../apps/api/src/services/diagnostics.ts';
import { VERSION } from '../../apps/api/src/lib/version.ts';
import { updateSweep } from '../../apps/api/src/services/updates.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

const key = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const pub = key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
const source = {
  format: 1 as const,
  minimumSupported: '0.0.1',
  releases: [
    { version: VERSION, date: '2026-12-02', notes: [] as string[] },
    { version: '99.0.0', date: '2026-12-09', notes: ['Better'] },
  ],
  advisories: [] as unknown[],
};
const vuln = (id: string, o: object = {}) => ({ id, severity: 'high', summary: `Flaw ${id}`, fixed: '99.0.0', ...o });
const ago = (days: number) => new Date(Date.now() - days * 86_400_000);
it('the script that holds the signing key signs what installations accept, and refuses another key', () => {
  const dir = tempDir('rel-');
  const run = (args: string[], env: object) =>
    spawnSync(process.execPath, args, { encoding: 'utf8', env: { ...process.env, ...env } });
  const pem = key.privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  const pub = key.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  expect(run(['--import', 'tsx', 'scripts/releases.ts', 'payload', join(dir, 'p')], {}).status).toBe(0);
  const r = run(['scripts/release-key.mjs', 'sign', join(dir, 'p'), join(dir, 'out')], {
    DNB_RELEASE_SIGNING_KEY: pem,
    DNB_RELEASE_TEST_KEY: pub,
  });
  expect(r.stderr).toBe('');
  expect(openReleases(readFileSync(join(dir, 'out'), 'utf8'), [pub]).format).toBe(1);
  const listed = run(['scripts/release-key.mjs', 'list', join(dir, 'list')], {
    DNB_RELEASE_SIGNING_KEY: pem,
    DNB_RELEASE_TEST_KEY: pub,
  });
  expect(listed.stderr).toBe('');
  const { generatedAt, ...rest } = openReleases(readFileSync(join(dir, 'list'), 'utf8'), [pub]);
  expect(Math.abs(Date.now() - Date.parse(generatedAt))).toBeLessThan(60_000);
  expect(rest).toEqual(sourceSchema.parse(JSON.parse(readFileSync('releases/releases.json', 'utf8'))));
  expect(run(['scripts/release-key.mjs', 'check'], { DNB_RELEASE_SIGNING_KEY: pem }).status).toBe(1);
  expect(
    readFileSync('scripts/release-key.mjs', 'utf8')
      .match(/from '([^']+)'/g)!
      .every((x) => x.includes("'node:")),
  ).toBe(true);
});
const file = (o: object = {}, at = new Date(), k = key.privateKey) => signReleases({ ...source, ...o }, k, at);

describe('the signed release file', () => {
  it('accepts only an untouched file signed by a known key', () => {
    const f = file();
    expect(openReleases(f, [pub]).releases).toHaveLength(2);
    expect(() => openReleases(file({}, new Date(), other.privateKey), [pub])).toThrow(/signature/);
    expect(() => openReleases(f.replace('Better', 'Worse!'), [pub])).toThrow(/signature/);
    for (const junk of ['', 'x', '{}', 'null', '[]', '{"payload":1,"signature":"a"}'])
      expect(() => openReleases(junk, [pub]), junk).toThrow(/not a release file/);
    expect(
      openReleases(file({}, new Date(), other.privateKey), [
        pub,
        other.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'),
      ]),
    ).toBeTruthy(); // key rotation
  });
  it('compares versions by number, and knows which an advisory affects', () => {
    expect(['0.10.0', '0.2.0', '0.1.12', '0.1.2'].sort(compareVersions)).toEqual([
      '0.1.2',
      '0.1.12',
      '0.2.0',
      '0.10.0',
    ]);
    const a = { id: 'DNB-2026-1', severity: 'high' as const, summary: 'x', introduced: '0.2.0', fixed: '0.3.1' };
    expect(['0.1.9', '0.2.0', '0.3.0', '0.3.1'].map((v) => affects(a, v))).toEqual([false, true, true, false]);
    expect(affects({ ...a, introduced: undefined, fixed: undefined }, '9.9.9')).toBe(true);
    expect(assess('0.1.0', openReleases(file({ minimumSupported: '0.2.0' }), [pub]))).toMatchObject({
      latest: '99.0.0',
      supported: false,
    });
  });
  it('the file in the repository is valid, lists this version, and the built-in keys are usable', () => {
    const s = sourceSchema.parse(JSON.parse(readFileSync('releases/releases.json', 'utf8')));
    expect(s.releases.map((r) => r.version)).toContain(VERSION);
    expect(compareVersions(VERSION, s.minimumSupported)).toBeGreaterThanOrEqual(0);
    expect(() => openReleases(file(), RELEASE_KEYS)).toThrow(/signature/);
  });
});

describe('update check', () => {
  let h: Harness;
  let admin: Client;
  let server: Server;
  let reply: { status: number; body: string };
  let seen: Record<string, unknown>[] = [];
  const put = (f: string) => admin.post('/api/updates/import', { file: f });
  const events = (action = 'system.vulnerable_version') =>
    h.db.query<{ target_label: string; reason: string }>(
      `SELECT target_label, reason FROM audit_events WHERE action = $1 ORDER BY seq`,
      [action],
    );
  beforeAll(async () => {
    server = createServer((req, res) => {
      seen.push(req.headers);
      res.writeHead(reply.status);
      res.end(reply.body);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    h = await createHarness({
      releaseKeys: [pub],
      updateUrl: `http://127.0.0.1:${(server.address() as { port: number }).port}/dnb-releases.json`,
    });
    admin = new Client(h.app);
    await admin.login('admin');
    const c = new FakeConnector(h.app);
    await c.register(h.enrollmentToken);
    await c.heartbeat({ version: '0.0.9' });
  });
  beforeEach(async () => {
    seen = [];
    reply = { status: 404, body: '' };
    await h.db.query(`DELETE FROM instance_state WHERE name LIKE 'release%'`);
  });
  afterAll(async () => {
    server.close();
    await h?.close();
  });

  it('says nothing it does not know', async () => {
    expect((await admin.get('/api/updates')).body).toMatchObject({
      version: VERSION,
      latest: null,
      supported: null,
      advisories: [],
      information: null,
      connectors: [],
      automatic: true,
      lastCheck: null,
    });
  });
  it('an imported file shows newer releases and connectors that lag behind; only super admins import', async () => {
    const r = await put(file());
    expect(r.status, r.text).toBe(200);
    expect(r.body).toMatchObject({
      latest: '99.0.0',
      supported: true,
      advisories: [],
      information: { ageDays: 0, stale: false },
    });
    expect(r.body.connectors).toEqual([expect.objectContaining({ name: 'test-connector', version: '0.0.9' })]);
    const auditor = new Client(h.app);
    await auditor.login('dave');
    expect((await auditor.post('/api/updates/import', { file: file() })).status).toBe(403);
    expect(await events('system.releases_imported')).toHaveLength(1);
  });
  it('refuses forged, older and future files, and keeps the one it has', async () => {
    await put(file({}, ago(1)));
    expect((await put(file({}, new Date(), other.privateKey))).body.error.message).toMatch(/signature/);
    expect((await put(file({ advisories: [] }, ago(5)))).body.error.message).toMatch(
      /older than the one already imported/,
    );
    expect((await put(file({}, ago(-3)))).body.error.message).toMatch(/future/);
    expect((await admin.get('/api/updates')).body.information.ageDays).toBe(1);
    await h.db.query(`UPDATE instance_state SET state = replace(state, 'Better', 'Forged') WHERE name = 'releases'`); // changed in the database
    expect((await admin.get('/api/updates')).body.information).toBeNull();
  });
  it('old information is called old', async () => {
    await put(file({}, ago(90)));
    expect((await admin.get('/api/updates')).body.information).toMatchObject({ ageDays: 90, stale: true });
  });

  it('a vulnerability in the running version: once per advisory in the audit log, on the Overview, as a metric and in the diagnostics', async () => {
    const before = (await events()).length;
    const r = await put(file({ advisories: [vuln('DNB-2026-001'), vuln('DNB-2026-002', { fixed: '0.0.5' })] }, ago(2)));
    expect(r.body.advisories.map((a: { id: string }) => a.id)).toEqual(['DNB-2026-001']);
    expect((await events()).slice(before)).toEqual([
      { target_label: 'DNB-2026-001', reason: `Flaw DNB-2026-001 (high). Upgrade from ${VERSION} to 99.0.0 or later.` },
    ]);
    expect(await updateSweep(h.app.deps)).toEqual([]);
    expect(await updateSweep(h.app.deps, '99.0.0')).toEqual([]);
    expect(await updateSweep(h.app.deps)).toEqual([]); // a rolling upgrade does not repeat it
    expect((await put(file({ advisories: [vuln('DNB-2026-001'), vuln('DNB-2026-003')] }, ago(1)))).status).toBe(200);
    expect((await events()).slice(before).map((e) => e.target_label)).toEqual(['DNB-2026-001', 'DNB-2026-003']);
    expect((await admin.get('/api/overview')).body.updates.advisories).toHaveLength(2);
    const m = (await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' })).body;
    expect(m).toContain('dnb_known_vulnerabilities 2');
    expect(m).toContain(`dnb_build_info{version="${VERSION}"} 1`);
    const d = await diagnose({ db: h.db, config: h.config, env: {}, askApi: false, checkPublicUrl: false });
    expect(d.problems.join()).toContain('Known vulnerability DNB-2026-001 (high)');
  });

  it('fetches the file when the operator allows it, without saying who asks; failures are shown and repeated later', async () => {
    reply = { status: 200, body: file() };
    await updateSweep(h.app.deps);
    await updateSweep(h.app.deps);
    expect(seen).toHaveLength(1);
    expect(seen[0]!['user-agent']).toBe('dnb'); // twice a day, whatever the number of replicas
    expect((await admin.get('/api/updates')).body).toMatchObject({ latest: '99.0.0', lastCheck: { error: null } });
    reply = { status: 404, body: 'no' };
    expect((await admin.post('/api/updates/check')).body).toMatchObject({
      latest: '99.0.0',
      lastCheck: { error: 'Could not fetch the release file: the server answered HTTP 404' },
    });
    reply = { status: 200, body: 'x'.repeat(900_000) };
    expect((await admin.post('/api/updates/check')).body.lastCheck.error).toMatch(/too large/);
    reply = { status: 200, body: file({}, new Date(), other.privateKey) };
    expect((await admin.post('/api/updates/check')).body.lastCheck.error).toMatch(/signature/);
    await h.db.query(`UPDATE instance_state SET changed_at = now() - interval '13 hours' WHERE name = 'release_check'`);
    reply = { status: 200, body: file() };
    await updateSweep(h.app.deps);
    expect((await admin.get('/api/updates')).body.lastCheck.error).toBeNull();
  });
  it('contacts nothing unless the operator set an address', async () => {
    const url = h.config.updateUrl;
    h.config.updateUrl = undefined;
    try {
      await updateSweep(h.app.deps);
      expect((await admin.post('/api/updates/check')).status).toBe(409);
      expect(seen).toHaveLength(0);
      expect((await admin.get('/api/updates')).body).toMatchObject({ automatic: false, lastCheck: null });
    } finally {
      h.config.updateUrl = url;
    }
  });
});
