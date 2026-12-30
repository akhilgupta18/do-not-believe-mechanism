/** Roadmap item 6, stage C: known-bad files and new startup entries, through the real agent to the access decision. */
import { signedBy } from '../helpers/deviceKey.ts';
import { readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_DEEPER, type DeeperProfile } from '@dnb/policy';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { approvalKey, type StartupEntry } from '../../apps/agent/src/detect.ts';
import type { HealthRules } from '../../apps/agent/src/health.ts';
import { Client, codeForAgent, createHarness, type Harness } from '../helpers/harness.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { describe as describeAlert } from '../../apps/api/src/services/alerts.ts';
import { tempDir } from '../helpers/tmp.ts';

const BAD = 'a'.repeat(64);
const WORSE = 'b'.repeat(64);
const OTHER = 'c'.repeat(64);
let h: Harness;
let url = '';
let admin: Client;
let alice: Client;
let agent: DeviceAgent;
let id = '';
/** What is on the computer. Like the real collector, the answer holds only what is on the list, or not in the record. */
let files: { sha256: string; path: string }[] = [];
let entries: StartupEntry[] = [];
const lists: (string[] | undefined)[] = [];
const collect = async (want: readonly string[], r?: HealthRules) => {
  lists.push(r?.badFiles);
  hidden = [...(r?.approved ?? [])];
  const b = r?.baseline;
  let rec = b?.load() ?? null;
  if (want.includes('startupEntries') && !rec) {
    rec = { at: new Date().toISOString(), known: Object.fromEntries(entries.map((e) => [e.path, e.sha256])) };
    b!.save(rec);
  }
  return {
    osType: 'linux' as const,
    osVersion: '24.04',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
    hostname: 'pc',
    evidence: {},
    ...(want.length
      ? {
          health: {
            ...(want.includes('knownBadFiles') && r?.badFiles
              ? { knownBadFiles: { found: files.filter((f) => r.badFiles!.includes(f.sha256)) } }
              : {}),
            ...(want.includes('startupEntries')
              ? {
                  startupEntries: {
                    added: entries.filter((e) => rec!.known[e.path] !== e.sha256),
                    baselineAt: rec!.at,
                  },
                }
              : {}),
          },
        }
      : {}),
  };
};
let hidden: string[] = []; // keys the agent was told are approved
const deeper = (over: Partial<DeeperProfile>) =>
  admin.patch('/api/settings', { posture: { deeper: { ...DEFAULT_DEEPER, ...over } } });
const device = async () =>
  (await admin.get(`/api/devices/${id}`)).body as {
    posture_status: string;
    failed_checks: string[];
    health: Record<string, any> | null;
  };
const signals = async () =>
  h.db.query<{ id: string; user_id: string; severity: string; description: string; status: string }>(
    `SELECT * FROM risk_signals WHERE device_id = $1 AND kind = 'known_bad_file' ORDER BY created_at`,
    [id],
  );
const audits = async (action: string) =>
  h.db.query<{ reason: string; details: any }>(
    `SELECT reason, details FROM audit_events WHERE action = $1 ORDER BY seq`,
    [action],
  );
const raw = (health: object, badFilesVersion?: string) =>
  h.app.inject({
    method: 'POST',
    url: '/api/device-agent/checkin',
    headers: signedBy(agent, '/api/device-agent/checkin'),
    payload: {
      osType: 'linux',
      osVersion: '24.04',
      diskEncrypted: true,
      edrRunning: true,
      firewallEnabled: true,
      health,
      badFilesVersion,
    },
  });
const add = (...f: { sha256: string; label?: string }[]) => admin.post('/api/bad-files', { files: f });

beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  admin = new Client(h.app);
  await admin.login('admin');
  alice = new Client(h.app);
  await alice.login('alice');
  agent = new DeviceAgent({ stateDir: tempDir('dnb-det-'), log: () => undefined, collect });
  id = (await agent.enroll(url, await codeForAgent(agent, url, alice))).deviceId;
  expect((await admin.patch(`/api/devices/${id}`, { managed: true })).status).toBe(200);
});
afterAll(async () => {
  await h?.close();
});

describe('known-bad files', () => {
  it('the list: bulk add, duplicates, names, search; nonsense and the empty file are refused', async () => {
    expect((await add({ sha256: BAD.toUpperCase(), label: 'Miner' }, { sha256: BAD })).body).toEqual({
      added: 1,
      known: 0,
    });
    expect((await add({ sha256: BAD, label: 'Other name' }, { sha256: OTHER })).body).toEqual({ added: 1, known: 1 });
    expect((await admin.get('/api/bad-files?q=other')).body.items).toEqual([]);
    expect((await admin.get('/api/bad-files?q=MIN')).body).toMatchObject({
      total: 2,
      items: [{ sha256: BAD, label: 'Miner' }],
    });
    for (const sha256 of ['x', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'])
      expect((await add({ sha256 })).status).toBe(400);
    expect((await alice.get('/api/bad-files')).status).toBe(403);
    expect((await alice.post('/api/bad-files', { files: [{ sha256: WORSE }] })).status).toBe(403);
  });
  it('an emergency session changes neither the list nor the approvals', async () => {
    const c = (await admin.post('/api/emergency-access', { label: 'Safe' })).body;
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    expect(
      (
        await bg.post('/api/auth/emergency', {
          organization: c.organization,
          account: c.account,
          password: c.password,
          code: totp(c.totpSecret),
        })
      ).status,
    ).toBe(200);
    for (const r of [
      await bg.post('/api/bad-files', { files: [{ sha256: WORSE }] }),
      await bg.del(`/api/bad-files/${BAD}`),
      await bg.post(`/api/devices/${id}/startup-entries/approve`, { path: '/x', sha256: BAD }),
      await bg.del('/api/startup-approvals/x'),
    ]) {
      expect(r.status).toBe(403);
      expect(r.body.error.message).toMatch(/Emergency sessions cannot/);
    }
    expect((await admin.get('/api/bad-files')).body.total).toBe(2);
  });
  it('the agent gets the list once, answers in the same go, and fetches it again only when it changed', async () => {
    files = [{ sha256: WORSE, path: '~/Downloads/fine-so-far' }];
    await deeper({ knownBadFiles: { level: 'block' } });
    expect(await agent.checkin()).toMatchObject({ status: 'healthy' });
    expect(lists.at(-1)).toEqual([BAD, OTHER]);
    const again = await agent.checkin();
    expect(again.badFiles).toEqual({ version: agent.state!.badFiles!.version });
    expect(lists.at(-1)).toEqual([BAD, OTHER]);
    expect((await device()).health).toEqual({ knownBadFiles: { found: [] } });
    expect(await signals()).toEqual([]);
  });
  it("a file on the list blocks the computer and raises its owner's risk: once, not at every check-in", async () => {
    await add({ sha256: WORSE, label: 'Stealer' });
    const r = await agent.checkin();
    await agent.checkin();
    expect(r).toMatchObject({ status: 'blocked', failed: ['known_bad_files'] });
    const s = await signals();
    const me = (await h.db.one<{ user_id: string }>(`SELECT user_id FROM devices WHERE id = $1`, [id]))!;
    expect(s).toHaveLength(1);
    expect(s[0]).toMatchObject({
      user_id: me.user_id,
      severity: 'high',
      status: 'open',
      description: expect.stringContaining('Stealer (~/Downloads/fine-so-far)'),
    });
    expect(await audits('device.known_bad_file')).toHaveLength(1);
    const e = (await h.db.one<Parameters<typeof describeAlert>[0]>(
      `SELECT * FROM audit_events WHERE action = 'device.known_bad_file'`,
    ))!;
    expect(describeAlert(e)).toMatchObject({
      title: 'Known-bad file on a computer',
      detail: expect.stringContaining('Found Stealer (~/Downloads/fine-so-far).'),
    });
    // A second file: in the audit log, while the open signal already counts.
    files.push({ sha256: BAD, path: '/opt/m' });
    await agent.checkin();
    expect(await signals()).toHaveLength(1);
    expect((await audits('device.known_bad_file')).at(-1)!.details.files).toMatchObject([
      { sha256: BAD, path: '/opt/m' },
    ]);
    // Resolved by an administrator: the same files don't bring it back, the block stays.
    expect((await admin.post(`/api/risk-signals/${s[0]!.id}/resolve`, { note: 'known' })).status).toBe(200);
    expect((await agent.checkin()).status).toBe('blocked');
    expect((await signals()).filter((x) => x.status === 'open')).toEqual([]);
  });
  it('taking a file off the list frees the computer at once', async () => {
    await admin.del(`/api/bad-files/${BAD}`);
    expect((await device()).posture_status).toBe('blocked');
    expect((await admin.del(`/api/bad-files/${WORSE}`)).body).toEqual({
      ok: true,
      devicesRechecked: 1,
      signalsResolved: 0,
    });
    expect(await device()).toMatchObject({ posture_status: 'healthy', health: { knownBadFiles: { found: [] } } });
    expect((await admin.del(`/api/bad-files/${WORSE}`)).status).toBe(404);
    expect((await agent.checkin()).status).toBe('healthy');
  });
  it("an agent can't report files that are not on the list, or put its own name on one", async () => {
    expect(
      (
        await raw({
          knownBadFiles: {
            found: [
              { sha256: WORSE, path: '/home/alice/private.pdf' },
              { sha256: OTHER, path: '/x', label: 'fake' },
            ],
          },
        })
      ).statusCode,
    ).toBe(200);
    expect((await device()).health).toEqual({ knownBadFiles: { found: [{ sha256: OTHER, path: '/x' }] } });
    await agent.checkin();
    await deeper({});
    expect((await device()).health).toBeNull();
    await agent.checkin();
    expect(agent.state!.badFiles).toBeUndefined();
  });
});

describe('known-bad files: what the server remembers', () => {
  const open = async () => (await signals()).filter((x) => x.status === 'open');
  const alerts = async () => (await audits('device.known_bad_file')).length;
  const find = (found: { sha256: string; path: string }[] | null, extra = {}) =>
    raw({ knownBadFiles: { found, ...extra } });
  it('a find that comes and goes is one alert while its signal is open; a search that starts over does not free the computer', async () => {
    await h.db.query(`UPDATE risk_signals SET status = 'resolved'`);
    await add({ sha256: WORSE, label: 'Stealer' });
    await deeper({ knownBadFiles: { level: 'block' } });
    await raw({ knownBadFiles: { found: [] } });
    const n = await alerts();
    const f = [{ sha256: WORSE, path: '/opt/w' }];
    expect((await find(f)).json().status).toBe('blocked');
    expect(await alerts()).toBe(n + 1);
    expect((await find(null, { unfinished: true })).json().status).toBe('blocked');
    expect((await device()).health!.knownBadFiles.found).toMatchObject(f);
    for (const x of [[], f, null, f, [], f]) await find(x);
    await raw({});
    await find(f);
    expect(await alerts()).toBe(n + 1);
    expect(await open()).toHaveLength(1);
    // Settled by an administrator, gone, and back again: that is news.
    await admin.post(`/api/risk-signals/${(await open())[0]!.id}/resolve`, { note: 'cleaned' });
    await find(f);
    expect(await alerts()).toBe(n + 1);
    await find([]);
    await find(f);
    expect(await alerts()).toBe(n + 2);
    expect(await open()).toHaveLength(1);
  });
  it('a first search through many files warns, and does not lock the person out', async () => {
    await find([]);
    expect((await find(null, { unfinished: true })).json()).toMatchObject({
      status: 'warning',
      failed: ['known_bad_files'],
    });
    await h.db.query(
      `UPDATE devices SET health = jsonb_set(health, '{knownBadFiles,unfinishedSince}', '"2026-01-01T00:00:00Z"') WHERE id = $1`,
      [id],
    );
    expect((await find(null, { unfinished: true, unfinishedSince: new Date().toISOString() })).json().status).toBe(
      'blocked',
    );
  });
  it('taking a file off the list settles the signals that were only about it', async () => {
    await find([
      { sha256: WORSE, path: '/opt/w' },
      { sha256: OTHER, path: '/opt/o' },
    ]);
    expect(await open()).toHaveLength(1);
    expect((await admin.del(`/api/bad-files/${WORSE}`)).body.signalsResolved).toBe(0);
    expect(await open()).toHaveLength(1); // the other one is still listed
    await find([]);
    expect((await admin.del(`/api/bad-files/${OTHER}`)).body.signalsResolved).toBe(1);
    expect(await open()).toEqual([]);
  });
  it("the memory is the server's own: shown to nobody", async () => {
    expect(JSON.stringify((await admin.get(`/api/devices/${id}`)).body)).not.toContain('detection_memory');
    expect(JSON.stringify((await alice.get('/api/portal/devices')).body)).not.toContain('detection_memory');
    await deeper({});
  });
});

describe('new startup entries', () => {
  const job: StartupEntry = { kind: 'scheduled job', path: '/etc/cron.d/job', sha256: BAD, runs: '/opt/job' };
  it('what was there at first is never sent; something new warns, and never closes anything', async () => {
    entries = [{ kind: 'system service', path: '/etc/systemd/system/old.service', sha256: OTHER }];
    expect((await deeper({ startupEntries: { level: 'block' as never } })).status).toBe(400);
    await deeper({ startupEntries: { level: 'warn' } });
    expect((await agent.checkin()).status).toBe('healthy');
    expect(JSON.stringify((await device()).health)).not.toContain('old.service');
    entries.push(job);
    expect(await agent.checkin()).toMatchObject({ status: 'warning', failed: ['startup_entries'] });
    await agent.checkin();
    expect((await device()).health!.startupEntries.added).toEqual([job]);
    expect(await audits('device.startup_entry_added')).toHaveLength(1);
  });
  it('approved by path and content, for all computers at once; changed later it is new again', async () => {
    const other = new DeviceAgent({ stateDir: tempDir('dnb-det-'), log: () => undefined, collect });
    entries = [];
    const o = (await other.enroll(url, await codeForAgent(other, url, alice))).deviceId;
    await admin.patch(`/api/devices/${o}`, { managed: true });
    entries = [job];
    expect((await other.checkin()).status).toBe('warning');
    await agent.checkin();
    const approve = (b: object, c = admin) => c.post(`/api/devices/${id}/startup-entries/approve`, b);
    expect((await approve({ path: job.path, sha256: WORSE })).status).toBe(409);
    expect((await approve({ path: job.path, sha256: BAD }, alice)).status).toBe(403);
    expect((await approve({ path: job.path, sha256: BAD })).body).toEqual({ ok: true, devicesRechecked: 2 });
    expect((await device()).posture_status).toBe('healthy');
    expect((await agent.checkin()).status).toBe('healthy');
    expect((await other.checkin()).status).toBe('healthy');
    await agent.checkin();
    expect(hidden).toEqual([approvalKey(job)]);
    expect((await raw({ startupEntries: { added: [job] } })).json().status).toBe('healthy'); // an agent that doesn't know yet
    entries = [{ ...job, sha256: WORSE, changed: true }];
    expect((await agent.checkin()).status).toBe('warning');
    // The approval can be taken back.
    entries = [job];
    expect((await agent.checkin()).status).toBe('healthy');
    const a = (await admin.get('/api/startup-approvals?q=cron')).body.items;
    expect(a).toMatchObject([{ path: job.path, runs: '/opt/job' }]);
    expect((await admin.del(`/api/startup-approvals/${a[0].id}`)).status).toBe(200);
    expect((await agent.checkin()).status).toBe('warning');
  });
  it("deleting the agent's record starts it over, and that is written down with what was new before", async () => {
    const f = join(agent.stateDir, 'startup.json');
    expect(JSON.parse(readFileSync(f, 'utf8'))).toMatchObject({ deviceId: id });
    rmSync(f);
    expect((await agent.checkin()).status).toBe('healthy');
    expect((await audits('device.startup_record_renewed')).map((x) => x.details.entriesBefore)).toEqual([[job]]);
    // Also when a failed or missing answer comes in between.
    await raw({ startupEntries: { added: [job], baselineAt: '2026-05-01T00:00:00Z' } });
    await raw({ startupEntries: { added: null, note: 'the check failed' } });
    await raw({});
    await raw({ startupEntries: { added: [], baselineAt: '2026-06-01T00:00:00Z' } });
    expect((await audits('device.startup_record_renewed')).at(-1)!.details).toEqual({
      from: '2026-05-01T00:00:00Z',
      to: '2026-06-01T00:00:00Z',
      entriesBefore: [job],
    });
  });
  it('a computer that is enrolled again begins a new record', async () => {
    entries.push({ kind: 'start script', path: '/etc/rc.local', sha256: OTHER });
    expect((await agent.checkin()).status).toBe('warning');
    id = (await agent.enroll(url, await codeForAgent(agent, url, alice))).deviceId;
    await admin.patch(`/api/devices/${id}`, { managed: true });
    expect((await agent.checkin()).status).toBe('healthy');
    expect(JSON.parse(readFileSync(join(agent.stateDir, 'startup.json'), 'utf8')).deviceId).toBe(id);
  });
});
