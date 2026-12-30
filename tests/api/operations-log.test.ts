/** The audit log, its destinations, keys and reports: fixes of the review of 2026-12-24. */
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { createServer } from 'node:http';
import { createServer as tcp } from 'node:net';
import { clearOfMinuteEnd, Client, createHarness, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';
import { asOwner, retainAudit } from '../../apps/api/src/db/auditRetention.ts';
import { AuditLog, redact } from '../../apps/api/src/lib/audit.ts';
import { connectorHealthSweep } from '../../apps/api/src/services/jobs.ts';
import { auditStreamSweep, formatBatch } from '../../apps/api/src/services/auditStream.ts';
import { createDb } from '../../apps/api/src/db/index.ts';
import { signReleases } from '../../apps/api/src/lib/releases.ts';
import { storeReleases, updateSweep } from '../../apps/api/src/services/updates.ts';
import { sendReport, securityReportSweep, lastSlot } from '../../apps/api/src/services/securityReport.ts';
import { loadConfig } from '../../apps/api/src/config.ts';
import { generateKeyPairSync } from 'node:crypto';
const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true });
});
afterAll(async () => {
  vi.useRealTimers();
  await h?.close();
});
const sys = { type: 'system' as const, label: 't' };

it('dates in details are kept', async () => {
  const id = await h.app.deps.audit.record({
    tenantId: T,
    actor: sys,
    action: 'x.date',
    result: 'info',
    details: { until: new Date('2026-01-01T00:00:00Z') },
  });
  const r = await h.db.one<{ details: any }>(`SELECT details FROM audit_events WHERE id = $1`, [id]);
  expect(r!.details).toEqual({ until: '2026-01-01T00:00:00.000Z' });
});

it('replicas with slightly different clocks at the month boundary, then retention', async () => {
  await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_skew', 'Skew', 'skew')`);
  await h.db.query(`SELECT dnb_audit_partition('2025-03-01'::date)`);
  await h.db.query(`SELECT dnb_audit_partition('2025-04-01'::date)`);
  const a = new AuditLog(h.db),
    b = new AuditLog(h.db);
  vi.useFakeTimers({ toFake: ['Date'] });
  const at = async (l: AuditLog, t: string) => {
    vi.setSystemTime(new Date(t));
    await l.record({ tenantId: 'tnt_skew', actor: sys, action: 'x.y', result: 'info' });
  };
  await at(a, '2025-03-31T23:59:50.000Z');
  await at(a, '2025-04-01T00:00:00.010Z');
  await at(b, '2025-03-31T23:59:59.990Z');
  await at(a, '2025-04-01T00:00:01.000Z');
  vi.useRealTimers();
  expect((await a.verify('tnt_skew')).ok).toBe(true);
  await retainAudit(h.db, { before: new Date('2025-04-01T00:00:00Z'), archiveDir: tempDir('r06-') });
  expect(await a.verify('tnt_skew')).toMatchObject({ ok: true });
});

it('a receiver that accepts less than we send at a time still gets a backlog of larger events', async () => {
  const sizes: number[] = [];
  const s = createServer((q, r) => {
    let n = 0;
    q.on('data', (d) => {
      n += d.length;
    });
    q.on('end', () => {
      sizes.push(n);
      r.writeHead(n > 200_000 ? 413 : 200);
      r.end();
    });
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_big', 'Big', 'big')`);
  const audit = h.app.deps.audit;
  await Promise.all(
    Array.from({ length: 300 }, (_, i) =>
      audit.record({
        tenantId: 'tnt_big',
        actor: sys,
        action: 'x.big',
        result: 'info',
        details: { i, list: Array.from({ length: 40 }, () => 'v'.repeat(100)) },
      }),
    ),
  );
  const enc = await h.app.deps.keys.encrypt('tnt_big', 'audit_sink.signing_secret', 'k');
  await h.db.query(
    `INSERT INTO audit_sinks (id, tenant_id, name, format, url, signing_secret_enc, enabled, cursor_seq) VALUES ('snk_big', 'tnt_big', 'S', 'json', $1, $2, true, 0)`,
    [`http://127.0.0.1:${(s.address() as any).port}/`, enc],
  );
  for (let i = 0; i < 6; i++) {
    await h.db.query(`UPDATE audit_sinks SET next_attempt_at = now() WHERE id = 'snk_big'`);
    await auditStreamSweep(h.app.deps);
  }
  s.close();
  const r = await h.db.one<any>(`SELECT cursor_seq, failures, last_error FROM audit_sinks WHERE id = 'snk_big'`);
  const last = (await h.db.one<{ s: string }>(
    `SELECT max(seq) AS s FROM audit_events WHERE tenant_id = 'tnt_big' AND action = 'x.big'`,
  ))!.s;
  expect(sizes.some((n) => n > 200_000)).toBe(true); // or this test says nothing about a refused batch
  expect(Number(r.cursor_seq)).toBeGreaterThanOrEqual(Number(last));
  expect([r.failures, r.last_error]).toEqual([0, null]);
});

it("one failed audit write must not lose the other connectors' events", async () => {
  const g = await h.db.one<any>(`SELECT id FROM connector_groups WHERE tenant_id = $1 LIMIT 1`, [T]);
  for (const n of ['a', 'b', 'c'])
    await h.db.query(
      `INSERT INTO connectors (id, tenant_id, connector_group_id, name, status, last_heartbeat_at) VALUES ($1, $2, $3, $1, 'healthy', now() - interval '1 hour')`,
      [`con_r06${n}`, T, g.id],
    );
  const got: string[] = [];
  let first = true;
  const audit = {
    record: async (e: any) => {
      if (first) {
        first = false;
        throw new Error('db blip');
      }
      got.push(e.target.id);
    },
  };
  const d = { ...h.app.deps, audit } as any;
  await connectorHealthSweep(d).catch(() => undefined);
  await connectorHealthSweep(d).catch(() => undefined);

  expect(
    got.filter((x) => x.startsWith('con_r06')).sort((x, y) => x.localeCompare(y)),
    'the one that failed, too',
  ).toEqual(['con_r06a', 'con_r06b', 'con_r06c']);
});

it('Splunk time keeps milliseconds', () => {
  const b = JSON.parse(formatBatch('splunk_hec', [{ occurred_at: new Date('2026-01-01T00:00:00.123Z') }]).body);
  expect(b.time).toBe(Date.parse('2026-01-01T00:00:00.123Z') / 1000);
});

it('a shredded tenant gets no new key by rotation', async () => {
  const k = h.app.deps.keys;
  await k.encrypt('tnt_skew', 'email.password', 'x');
  await k.cryptoShred('tnt_skew');
  await expect(k.encrypt('tnt_skew', 'email.password', 'x')).rejects.toThrow(/destroyed/);
  await k.rotateTenant('tnt_skew').catch(() => undefined);
  await expect(k.encrypt('tnt_skew', 'email.password', 'x')).rejects.toThrow(/destroyed/);
});

it('an advisory found while the operator tenant is unknown is alerted later', async () => {
  const kp = generateKeyPairSync('ed25519');
  const pub = kp.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  const cfg = { ...h.config, releaseKeys: [pub], operatorTenant: 'acme-later' };
  await storeReleases(
    h.db,
    cfg,
    signReleases(
      {
        format: 1,
        minimumSupported: '0.0.1',
        releases: [{ version: '9.0.0', date: '2026-01-01', notes: [] }],
        advisories: [{ id: 'DNB-2026-1', severity: 'high', summary: 's', fixed: '9.0.0' }],
      },
      kp.privateKey,
    ),
  );
  const d = { ...h.app.deps, config: cfg };
  await updateSweep(d);
  await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_later', 'L', 'acme-later')`);
  await updateSweep(d);
  expect(
    await h.db.one(
      `SELECT 1 AS x FROM audit_events WHERE tenant_id = 'tnt_later' AND action = 'system.vulnerable_version'`,
    ),
  ).toBeTruthy();
});

it('a required connector certificate without the header setting is refused at start', () => {
  process.env.DNB_CONNECTOR_CERT_REQUIRED = 'true';
  delete process.env.DNB_CLIENT_CERT_HEADER;
  try {
    expect(() => loadConfig()).toThrow();
  } finally {
    delete process.env.DNB_CONNECTOR_CERT_REQUIRED;
  }
});

it('a report whose sending was cut off (restart) is sent later', async () => {
  const now = new Date();
  const slot = lastSlot({ weekday: now.getUTCDay(), hourUtc: now.getUTCHours() }, now);
  await h.db.query(`UPDATE tenants SET settings = COALESCE(settings,'{}'::jsonb) || $2::jsonb WHERE id = $1`, [
    T,
    JSON.stringify({ securityReport: { enabled: true, weekday: now.getUTCDay(), hourUtc: now.getUTCHours() } }),
  ]);
  await h.app.deps.audit.record({ tenantId: T, actor: sys, action: 'x', result: 'info' });
  // the process dies after the claim
  const d = {
    ...h.app.deps,
    db: {
      ...h.db,
      one: h.db.one,
      query: (q: string, p: any) => {
        if (/FROM email_settings|UPDATE security_reports/.test(q)) throw new Error('killed');
        return h.db.query(q, p);
      },
    },
  } as any;
  await sendReport(d, T, slot).catch(() => undefined);
  const row = await h.db.one<any>(
    `SELECT recipients, error FROM security_reports WHERE tenant_id = $1 AND period_end = $2`,
    [T, slot],
  );
  await h.db.query(`UPDATE security_reports SET created_at = now() - interval '2 hours' WHERE tenant_id = $1`, [T]);
  const n = await securityReportSweep(h.app.deps, new Date(now.getTime() + 1000));
  const sent = await h.db.one(
    `SELECT 1 AS x FROM audit_events WHERE tenant_id = $1 AND action = 'security.report_sent'`,
    [T],
  );

  expect(sent).toBeTruthy();
});

it('requests over the address limit do not reach the database', async () => {
  const x = await createHarness({ rateLimitPerMinute: 3 });
  let looked = 0;
  const one = x.db.one;
  (x.app.deps.db as any).one = (q: string, p: any) => {
    if (/FROM user_sessions s/.test(q)) looked++;
    return one.call(x.db, q, p);
  };
  const st: number[] = [];
  await clearOfMinuteEnd(20);
  for (let i = 0; i < 20; i++)
    st.push((await x.app.inject({ url: '/healthz', headers: { cookie: `dnb_session=junk${i}` } })).statusCode);

  await x.close();
  expect(looked).toBeLessThanOrEqual(3);
});

it('a database that accepts connections and never answers: ping gives up', async () => {
  const socks: any[] = [];
  const s = tcp((c) => {
    socks.push(c);
    c.on('error', () => undefined);
  });
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const db = await createDb({ url: `postgres://u:p@127.0.0.1:${(s.address() as any).port}/x` });
  const r = await Promise.race([
    db.ping().then(
      () => 'ok',
      () => 'error',
    ),
    new Promise((r) => setTimeout(() => r('still waiting after 20 s'), 20_000)),
  ]);
  for (const c of socks) c.destroy();
  s.close();
  expect(r).toBe('error');
});
