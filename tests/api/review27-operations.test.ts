/** Things nobody would notice at once: logs that stop, alerts that get lost, a check that says "fine" when it isn't. */
import { createServer as createWeb, type Server } from 'node:http';
import { createServer, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { evaluate, type AccessContext, type Policy } from '@dnb/policy';
import { retainAudit, verifyArchive } from '../../apps/api/src/db/auditRetention.ts';
import { AuditLog, INSTALLATION } from '../../apps/api/src/lib/audit.ts';
import { alertSweep } from '../../apps/api/src/services/alerts.ts';
import { anchorChains, auditStreamSweep } from '../../apps/api/src/services/auditStream.ts';
import { emergencyModeSweep } from '../../apps/api/src/services/jobs.ts';
import { Keyring, LocalKeyProvider, VaultTransitProvider } from '../../apps/api/src/services/keys.ts';
import { controlMessage } from '../../apps/api/src/services/streams.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { tcpBench } from '../helpers/tcpApp.ts';
import { tempDir } from '../helpers/tmp.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let ada: Client;
let web: Server;
let url = '';
const smtp = [new FakeSmtp(), new FakeSmtp()] as const;
beforeAll(async () => {
  for (const s of smtp) await s.start();
  web = createWeb((q, r) => {
    q.resume();
    q.on('end', () => r.end('{}'));
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', () => r()));
  url = `http://127.0.0.1:${(web.address() as AddressInfo).port}/`;
  h = await createHarness({
    allowPrivateIdpUrls: true,
    smtpAllowedHosts: smtp.map((s) => `localhost:${s.port}`),
    operatorTenant: 'demo',
  } as never);
  ada = new Client(h.app);
  await ada.login('admin');
});
afterAll(async () => {
  vi.useRealTimers();
  web?.close();
  await h?.close();
  for (const s of smtp) await s.stop();
});
const sys = { type: 'system' as const, label: 'test' };
const org = (id: string) =>
  h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ($1, $1, $2)`, [id, id.replace('_', '-')]);
const sink = async (id: string, t: string, log = 'organization', enabled = true) =>
  h.db.query(
    `INSERT INTO audit_sinks (id, tenant_id, name, format, url, signing_secret_enc, enabled, cursor_seq, log) VALUES ($1,$2,$1,'json',$3,$4,$5,0,$6)`,
    [id, t, url, await h.app.deps.keys.encrypt(t, 'audit_sink.signing_secret', 'k'), enabled, log],
  );
const at = async (t: string, times: string[]) => {
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    const a = new AuditLog(h.db);
    for (const x of times) {
      vi.setSystemTime(new Date(x));
      await a.record({ tenantId: t, actor: sys, action: 'x.y', result: 'info' });
    }
  } finally {
    vi.useRealTimers();
  }
};

describe('archiving the audit log', () => {
  const retain = (before: string) => retainAudit(h.db, { before: new Date(before), archiveDir: tempDir('dnb-arch-') });
  it('waits for destinations of this log, paused ones too, and not for one that gets requests to apps', async () => {
    await org('tnt_ret');
    await h.db.query(`SELECT dnb_audit_partition('2025-03-01'::date)`);
    await at('tnt_ret', ['2025-03-10T00:00:00Z']);
    await sink('snk_paused', 'tnt_ret', 'organization', false);
    await expect(retain('2025-04-01')).rejects.toThrow(/snk_paused, paused.*resume or delete/);
    await h.db.query(`UPDATE audit_sinks SET deleted_at = now() WHERE id = 'snk_paused'`);
    await sink('snk_req', 'tnt_ret', 'requests');
    expect(await retain('2025-04-01')).toMatchObject([{ partition: 'audit_events_2025_03', events: 1 }]);
  });
  it('a clock that was wrong once: the month waits for the other one, and then both can be proved', async () => {
    await org('tnt_clk');
    for (const m of ['2025-05-01', '2025-06-01']) await h.db.query(`SELECT dnb_audit_partition($1::date)`, [m]);
    await at('tnt_clk', [
      '2025-05-10T00:00:00Z',
      '2025-06-20T00:00:00Z',
      '2025-05-10T00:01:00Z',
      '2025-06-21T00:00:00Z',
    ]);
    await expect(retain('2025-06-01')).rejects.toThrow(/dated 2025-06-20 \(a server's clock was wrong\)/);
    expect((await new AuditLog(h.db).verify('tnt_clk')).ok).toBe(true);
  });
});
it("fifty quiet destinations don't keep a busy one from its turn", async () => {
  for (let i = 0; i < 50; i++) {
    await org(`tnt_idle${i}`);
    await sink(`snk_idle${i}`, `tnt_idle${i}`);
  }
  await h.db.query(`UPDATE audit_sinks SET next_attempt_at = now() - interval '1 hour'`);
  await org('tnt_busy');
  await sink('snk_busy', 'tnt_busy');
  await h.app.deps.audit.record({ tenantId: 'tnt_busy', actor: sys, action: 'x.attack', result: 'info' });
  await auditStreamSweep(h.app.deps);
  expect(
    (await h.db.one<{ n: number }>(`SELECT cursor_seq::int AS n FROM audit_sinks WHERE id = 'snk_busy'`))!.n,
  ).toBeGreaterThan(0);
  await h.db.query(`DELETE FROM audit_sinks`);
});
it('keeping requests for less time loosens a protection, also while the log is off', async () => {
  expect((await ada.patch('/api/settings', { requestLog: false, requestLogDays: 300 })).status).toBe(200);
  await h.db.query(`UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_admin'`);
  expect((await ada.patch('/api/settings', { requestLogDays: 1 })).body.error?.code).toBe('REAUTH_REQUIRED');
  expect((await ada.patch('/api/settings', { requestLogDays: 301 })).status).toBe(200);
  await h.db.query(`UPDATE user_sessions SET created_at = now() WHERE user_id = 'usr_admin'`);
});
it("an anchor of the installation's log can be checked, by whoever may see that log", async () => {
  await h.app.deps.audit.record({ tenantId: INSTALLATION, actor: sys, action: 'x.y', result: 'info' });
  await anchorChains(h.app.deps);
  const a = (await ada.get('/api/audit/anchors?log=installation')).body.items[0] as {
    details: { seq: number; hash: string };
  };
  expect(a, 'there is one').toBeTruthy();
  const body = { seq: Number(a.details.seq), hash: a.details.hash };
  expect((await ada.post('/api/audit/verify-anchor', { ...body, log: 'installation' })).body).toMatchObject({
    ok: true,
    anchorMatches: true,
  });
  expect(
    (await ada.post('/api/audit/verify-anchor', { ...body, hash: '0'.repeat(64), log: 'installation' })).body,
  ).toMatchObject({ ok: false });
  const dave = new Client(h.app);
  await dave.login('dave');
  expect((await dave.post('/api/audit/verify-anchor', { ...body, log: 'installation' })).status).toBe(403);
  expect((await dave.get('/api/audit/anchors?log=installation')).status).toBe(403);
  expect((await dave.get('/api/audit/anchors')).status).toBe(200);
});
it('moving a running installation to Vault: the old keys open until rotate-kek, then Vault holds all of them', async () => {
  const local = new LocalKeyProvider(Buffer.alloc(32, 7));
  const wrapped = await local.wrap(Buffer.alloc(32, 9), 'ctx');
  const vault = (async (u: string, o?: { body?: string }) => {
    const b = JSON.parse(o?.body ?? '{}') as { plaintext?: string; ciphertext?: string };
    const json = u.includes('/keys/')
      ? { data: { latest_version: 1 } }
      : u.includes('/encrypt/')
        ? { data: { ciphertext: `vault:v1:${b.plaintext}` } }
        : b.ciphertext?.startsWith('vault:v1:')
          ? { data: { plaintext: b.ciphertext.slice(9) } }
          : { errors: ['invalid ciphertext: no prefix'] };
    return new Response(JSON.stringify(json), { status: 'errors' in json ? 400 : 200 });
  }) as unknown as typeof fetch;
  const o = { addr: 'https://vault', token: 't', key: 'dnb', fetchImpl: vault };
  await expect(new VaultTransitProvider(o).unwrap(wrapped.wrapped, wrapped.kekId, 'ctx')).rejects.toThrow(/no prefix/);
  expect(await new VaultTransitProvider({ ...o, before: local }).unwrap(wrapped.wrapped, wrapped.kekId, 'ctx')).toEqual(
    Buffer.alloc(32, 9),
  );
  const { db } = h;
  const before = new Keyring(db, local);
  const org1 = 'tnt_vault';
  await org(org1);
  const secret = await before.encrypt(org1, 'user.mfa_secret', 'hello');
  const moved = new Keyring(db, new VaultTransitProvider({ ...o, before: local }));
  expect(await moved.decrypt(org1, 'user.mfa_secret', secret)).toBe('hello');
  const r = await moved.rotateKek();
  expect(r.kekId).toBe('vault:dnb:v1');
  // The harness's own organization has a third key, which nobody gave us here: named, and left alone.
  expect(r.unreadable.map((x) => x.scope)).not.toContain(org1);
  expect(await db.query(`SELECT DISTINCT kek_id FROM data_keys WHERE scope = $1`, [org1])).toEqual([
    { kek_id: 'vault:dnb:v1' },
  ]);
  // Now without the old key.
  expect(await new Keyring(db, new VaultTransitProvider(o)).decrypt(org1, 'user.mfa_secret', secret)).toBe('hello');
});
it('the end of an emergency mode is written with the change: if the log fails, it is tried again, and the others are not lost', async () => {
  await h.db.query(
    `UPDATE applications SET emergency_eligible = true, emergency_until = now() - interval '1 second', emergency_started_at = now(), emergency_started_by = 'usr_admin', emergency_reason = 'x' WHERE id IN ('app_wiki', 'app_grafana')`,
  );
  const { audit } = h.app.deps;
  const real = audit.record.bind(audit);
  let failed = 0;
  const spy = vi.spyOn(audit, 'record').mockImplementation((e, t) => {
    if (e.action === 'app.emergency_mode_expired' && !failed++) return Promise.reject(new Error('blip'));
    return real(e, t);
  });
  const logged = async () =>
    (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE action = 'app.emergency_mode_expired'`,
    ))!.n;
  try {
    await expect(emergencyModeSweep(h.app.deps)).rejects.toThrow('blip');
    expect(await logged()).toBe(1);
    await emergencyModeSweep(h.app.deps);
    expect(await logged()).toBe(2);
    expect(await emergencyModeSweep(h.app.deps)).toBe(0);
  } finally {
    spy.mockRestore();
  }
});
it('an alert that waits for the pause goes out the old way before the mail server is replaced or removed', async () => {
  const server = (s: FakeSmtp) => ({
    host: 'localhost',
    port: s.port,
    security: 'none',
    fromAddress: 'it@corp.test',
    fromName: 'Corp IT',
  });
  const event = async (label: string) => {
    await h.app.deps.audit.record({
      tenantId: T,
      actor: sys,
      action: 'user.mfa_reset',
      result: 'success',
      target: { type: 'user', id: 'x', label },
    });
  };
  const has = (s: FakeSmtp, t: string) => JSON.stringify(s.mails).includes(t);
  expect((await ada.put('/api/settings/email', server(smtp[0]))).status).toBe(200);
  await event('first-one');
  await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
  await alertSweep(h.app.deps);
  expect(has(smtp[0], 'first-one')).toBe(true);
  await event('waiting-victim');
  expect((await ada.put('/api/settings/email', server(smtp[1]))).status).toBe(200);
  expect(has(smtp[0], 'waiting-victim')).toBe(true);
  expect(has(smtp[1], 'waiting-victim')).toBe(false);
  await event('second-victim');
  expect((await ada.del('/api/settings/email')).status).toBe(200);
  expect(has(smtp[1], 'second-victim')).toBe(true);
});
it('score, checklist and report say what is so', async () => {
  const check = async (k: string) =>
    (await ada.get('/api/security/score')).body.checks.find((c: { key: string }) => c.key === k);
  const bg = await ada.post('/api/emergency-access', { label: 'x' });
  expect(bg.status, bg.text).toBeLessThan(300);
  expect((await check('emergency')).status).toBe('pass');
  await h.db.query(`UPDATE users SET break_glass_used_at = now() + interval '1 second' WHERE kind = 'break_glass'`);
  expect(await check('emergency')).toMatchObject({
    status: 'warn',
    detail: expect.stringMatching(/not sealed again/),
    nextStep: expect.stringMatching(/Reseal/),
  });
  const step = async () =>
    (await ada.get('/api/onboarding')).body.steps.find((s: { key: string }) => s.key === 'policy').status;
  expect(await step()).toBe('complete');
  await h.db.query(`UPDATE policies SET enabled = false`);
  try {
    expect(await step()).not.toBe('complete');
  } finally {
    await h.db.query(`UPDATE policies SET enabled = true`);
  }
  await h.db.query(`UPDATE applications SET created_at = now() - interval '90 days'`);
  const unused = async () =>
    ((await ada.get('/api/security/reports/preview')).body.unusedApps as { name: string }[]).map((x) => x.name);
  expect(await unused()).toContain('Grafana');
  await h.app.deps.audit.record({
    tenantId: T,
    actor: { type: 'agent', id: 'agt_x', label: 'x' },
    action: 'agent.request',
    result: 'success',
    target: { type: 'application', id: 'app_grafana', label: 'Grafana' },
  });
  expect(await unused()).not.toContain('Grafana');
});
it("an answer that ends by time alone says when: a guest's end, and the end of emergency mode", () => {
  const now = new Date('2026-12-27T12:00:00Z');
  const p = {
    id: 'p',
    name: 'P',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 1,
    subjects: { users: ['u'] },
    targets: { all: true },
    conditions: {},
  } as Policy;
  const ctx = (guest?: string, emergency?: string) =>
    ({
      user: {
        id: 'u',
        email: 'u',
        groups: [],
        roles: [],
        ...(guest ? { guest: { until: guest, restricted: false, confirmed: true } } : {}),
      },
      authStrength: 'phishing_resistant',
      sessionStartedAt: now.toISOString(),
      device: { id: 'd', registered: true, managed: true, posture: 'healthy' },
      network: { ip: '1.1.1.1' },
      riskScore: 0,
      application: {
        id: 'a',
        name: 'A',
        sensitivity: 'low',
        published: true,
        connectorHealthy: true,
        type: 'web',
        ...(emergency ? { emergencyMode: true, emergencyUntil: emergency } : {}),
      },
      action: 'connect',
    }) as unknown as AccessContext;
  expect(evaluate([p], ctx(), { now }).until).toBeUndefined();
  expect(evaluate([p], ctx('2026-12-28T00:00:00.000Z'), { now }).until).toBe('2026-12-28T00:00:00.000Z');
  expect(evaluate([p], ctx('2026-12-28T00:00:00.000Z', '2026-12-27T13:00:00.000Z'), { now }).until).toBe(
    '2026-12-27T13:00:00.000Z',
  );
});
it('an app that breaks its connection in the middle: not a normal end; one that ends normally: is', async () => {
  let how: 'reset' | 'end' = 'reset';
  const app = createServer((s) => {
    s.on('error', () => undefined);
    s.write('part one ');
    setTimeout(() => {
      if (how === 'reset') s.resetAndDestroy();
      else s.end('and two');
    }, 150);
  });
  await new Promise<void>((r) => app.listen(0, '127.0.0.1', () => r()));
  const b = await tcpBench();
  try {
    const id = await b.addApp({ alias: 'raw', appType: 'tcp', port: (app.address() as AddressInfo).port });
    const row = (await b.h.db.one<{ connector_group_id: string; internal_port: number }>(
      `SELECT connector_group_id, internal_port FROM applications WHERE id = $1`,
      [id],
    ))!;
    const once = async () => {
      const s = await b.h.app.deps.streams.open(row.connector_group_id, id, '127.0.0.1', row.internal_port);
      let got = '';
      return new Promise<{ got: string; lost: boolean }>((r) => {
        s.on('data', (d: Buffer) => {
          got += d.toString();
        });
        s.on('close', (_why?: string, lost?: boolean) => r({ got, lost: !!lost }));
      });
    };
    expect(await once()).toMatchObject({ lost: true });
    how = 'end';
    expect(await once()).toEqual({ got: 'part one and two', lost: false });
  } finally {
    await b.close();
    app.close();
  }
  expect(controlMessage('{"t":"close","sid":1,"lost":"yes"}')).not.toHaveProperty('lost', true);
});
