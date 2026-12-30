/** Fixes of the review of 2026-12-23: nobody works unseen (alerts, SIEM destinations, audit log, database scope). */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createDb, migrate, scopeTag, type Db } from '../../apps/api/src/db/index.ts';
import { dbScope } from '../../apps/api/src/db/scope.ts';
import { recordDetections } from '../../apps/api/src/services/detections.ts';
import { alertSweep } from '../../apps/api/src/services/alerts.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let admin: Client;
const smtp = new FakeSmtp();
const evil = new FakeSmtp();
let hook: Server;
let hookUrl = '';
let posts: { path: string; body: string; key: string }[] = [];
const as = async (n: string) => {
  const c = new Client(h.app);
  await c.login(n);
  return c;
};
const mail = (port = smtp.port) => ({
  host: 'localhost',
  port,
  security: 'none',
  fromAddress: 'it@corp.test',
  fromName: 'Corp IT',
});
const event = (action: string, label: string, over: object = {}) =>
  h.app.deps.audit.record({
    tenantId: T,
    actor: { type: 'system', label: 'test' },
    action,
    result: 'success',
    target: { type: 'user', id: 'x', label },
    ...over,
  });
const sweep = async () => {
  await h.db.query(`UPDATE alert_channels SET next_attempt_at = now()`);
  return alertSweep(h.app.deps);
};
const alerts = (over: object = {}) => ({
  enabled: true,
  toAdmins: true,
  extraRecipients: ['soc@corp.test'],
  categories: ['emergency', 'lockouts', 'monitoring'],
  ...over,
});

beforeAll(async () => {
  await smtp.start();
  await evil.start();
  hook = createServer((q, r) => {
    let b = '';
    q.on('data', (d) => {
      b += d;
    });
    q.on('end', () => {
      posts.push({ path: q.url!, body: b, key: String(q.headers['x-key'] ?? '') });
      r.writeHead(200).end('ok');
    });
  });
  await new Promise<void>((r) => hook.listen(0, '127.0.0.1', () => r()));
  hookUrl = `http://127.0.0.1:${(hook.address() as AddressInfo).port}`;
  h = await createHarness({ smtpAllowedHosts: [`localhost:${smtp.port}`, `localhost:${evil.port}`] });
  h.config.allowPrivateIdpUrls = true;
  admin = await as('admin');
});
afterAll(async () => {
  await h?.close();
  await smtp.stop();
  await evil.stop();
  hook?.close();
});
beforeEach(() => {
  smtp.mails = [];
  evil.mails = [];
  posts = [];
});

describe('whoever got alerts until now hears that it ends', () => {
  const setUp = async () => {
    await admin.put('/api/settings/email', mail());
    expect((await admin.put('/api/settings/alerts', alerts())).status).toBe(200);
    await sweep();
    smtp.mails = [];
    evil.mails = [];
  };
  const told = (subject: RegExp) =>
    expect
      .poll(() =>
        smtp.mails
          .filter((m) => m.to.includes('soc@corp.test'))
          .map((m) => m.subject)
          .join(),
      )
      .toMatch(subject);
  it('through the old mail server when it is replaced or removed', async () => {
    await setUp();
    expect((await admin.put('/api/settings/email', mail(evil.port))).status).toBe(200);
    await told(/Mail server changed/);
    await setUp();
    expect((await admin.del('/api/settings/email')).status).toBe(200);
    await told(/Mail server removed/);
  });
  it('when email alerts are turned off, or no longer go to them', async () => {
    await setUp();
    expect((await admin.put('/api/settings/alerts', alerts({ enabled: false }))).status).toBe(200);
    await told(/turned off/);
    await setUp();
    expect((await admin.put('/api/settings/alerts', alerts({ extraRecipients: [] }))).status).toBe(200);
    await told(/Email alerts changed/);
    await setUp();
    expect((await admin.put('/api/settings/alerts', alerts({ categories: ['lockouts'] }))).status).toBe(200);
    await told(/Email alerts changed/);
  });
  it('in the old chat channel when it is paused, moved or deleted', async () => {
    for (const change of [{ enabled: false }, { url: `${hookUrl}/new` }, null]) {
      const c = await admin.post('/api/settings/alert-channels', {
        kind: 'slack',
        name: 'soc',
        url: `${hookUrl}/old`,
        categories: ['monitoring'],
      });
      expect(c.status).toBe(201);
      posts = [];
      expect(
        (change
          ? await admin.patch(`/api/settings/alert-channels/${c.body.id}`, change)
          : await admin.del(`/api/settings/alert-channels/${c.body.id}`)
        ).status,
      ).toBe(200);
      await expect.poll(() => posts.filter((p) => p.path === '/old').length).toBe(1);
      await admin.del(`/api/settings/alert-channels/${c.body.id}`);
    }
  });
});

describe('a flood hides nothing', () => {
  it('lockouts are listed last, and only lockouts wait for the long pause', async () => {
    await admin.put('/api/settings/email', mail());
    await admin.put('/api/settings/alerts', alerts());
    await sweep();
    smtp.mails = [];
    for (let i = 0; i < 20; i++) await event('user.locked', `p${i}`);
    await event('audit.sink_paused', 'Splunk');
    await event('auth.break_glass', 'bg-1');
    await sweep();
    expect(smtp.mails).toHaveLength(1);
    expect(smtp.mails[0]!.subject).toContain('Emergency account used');
    expect(smtp.mails[0]!.text).toContain('Audit streaming paused');
    expect(smtp.mails[0]!.text).toContain('And 2 more');
    smtp.mails = [];
    await event('user.locked', 'again');
    await sweep();
    expect(smtp.mails).toHaveLength(1); // the long pause begins
    smtp.mails = [];
    await h.db.query(`UPDATE alert_channels SET last_delivery_at = now() - interval '3 minutes'`);
    await event('user.locked', 'more');
    expect(await alertSweep(h.app.deps)).toBe(0);
    await event('audit.sink_paused', 'Splunk');
    await alertSweep(h.app.deps);
    expect(smtp.mails).toHaveLength(1);
  });
  it('one computer alerts once while its signal is open, but every find is recorded', async () => {
    const d = { tenantId: T, id: 'dev_alice_mbp', name: 'MBP', userId: 'usr_alice' };
    let memory = null;
    await sweep();
    smtp.mails = [];
    for (let i = 0; i < 4; i++) {
      await recordDetections(
        h.db,
        h.app.deps.audit,
        d,
        { knownBadFiles: { found: [{ sha256: `${i}`.repeat(64), path: `/tmp/${i}` }] } } as never,
        null,
        memory,
      );
      memory = (await h.db.one<{ m: never }>(`SELECT detection_memory AS m FROM devices WHERE id = 'dev_alice_mbp'`))!
        .m;
    }
    expect(await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'device.known_bad_file'`)).toHaveLength(4);
    await sweep();
    expect(smtp.mails).toHaveLength(1);
    expect(smtp.mails[0]!.subject).toMatch(/Known-bad file on a computer$/);
  });
});

it('a SIEM destination is not silenced by a new key, format or address without a recent sign-in, and it is told first', async () => {
  const id = (
    await admin.post('/api/audit/sinks', {
      name: 'siem',
      url: `${hookUrl}/siem`,
      format: 'json',
      authHeader: 'X-Key: right',
      fromNow: true,
    })
  ).body.id as string;
  const path = `/api/audit/sinks/${id}`;
  const c = (await admin.post('/api/emergency-access', {})).body;
  const { totp } = await import('../../apps/api/src/lib/crypto.ts');
  const e = new Client(h.app);
  await e.get('/api/auth/session');
  expect(
    (
      await e.post('/api/auth/emergency', {
        organization: c.organization,
        account: c.account,
        password: c.password,
        code: totp(c.totpSecret),
      })
    ).status,
  ).toBe(200);
  const old = await as('admin');
  await h.db.query(`UPDATE user_sessions SET created_at = now() - interval '8 hours' WHERE user_id = 'usr_admin'`);
  for (const body of [{ authHeader: 'X-Key: wrong' }, { format: 'splunk_hec' }, { url: `${hookUrl}/elsewhere` }])
    expect([(await old.patch(path, body)).status, (await e.patch(path, body)).status], JSON.stringify(body)).toEqual([
      403, 403,
    ]);
  expect((await old.patch(path, { name: 'SIEM' })).status).toBe(200);
  posts = [];
  expect((await (await as('admin')).patch(path, { authHeader: 'X-Key: wrong' })).status).toBe(200);
  expect(
    posts
      .filter((p) => p.key === 'right')
      .map((p) => p.body)
      .join(),
  ).toContain('audit.sink_redirected');
});

it('a checkpoint added over events that are still there is a broken log, not an intact one', async () => {
  const c = await as('admin');
  const rows = await h.db.query<{ seq: string; hash: string }>(
    `SELECT seq, hash FROM audit_events WHERE tenant_id = $1 ORDER BY seq`,
    [T],
  );
  const [victim, anchor] = [rows[3]!, rows[8]!];
  const check = async () =>
    (await c.post('/api/audit/verify-anchor', { seq: Number(anchor.seq), hash: anchor.hash })).body as { ok: boolean };
  expect((await check()).ok).toBe(true);
  await h.db.ownerTx(async (t) => {
    await t.exec('ALTER TABLE audit_events DISABLE TRIGGER USER');
    await t.query(`UPDATE audit_events SET reason = 'rewritten' WHERE seq = $1`, [victim.seq]);
    await t.exec('ALTER TABLE audit_events ENABLE TRIGGER USER');
    await t.query(
      `INSERT INTO audit_checkpoints (tenant_id, seq, hash, occurred_at, archive_file, archive_sha256, events) VALUES ($1,$2,$3,now(),'x','x',1)`,
      [T, rows.at(-1)!.seq, rows.at(-1)!.hash],
    );
  });
  expect((await check()).ok).toBe(false);
});

describe('temporary objects of the app role', () => {
  let db: Db;
  beforeAll(async () => {
    db = await createDb({});
    await migrate(db);
    expect(await db.enableRls()).toBe(true);
    await db.query(`INSERT INTO tenants (id, name, slug) VALUES ('t1','A','a'), ('t2','B','b')`);
  });
  afterAll(() => db.close());
  const t1 = <X>(f: () => Promise<X>) => dbScope.run({ system: false, tenantId: 't1' }, f);
  it('do not stand in for the table with the scope key', () =>
    t1(async () => {
      await db.query('CREATE TEMP TABLE dnb_internal (name text, value text)');
      await db.query(`INSERT INTO dnb_internal VALUES ('scope_key', 'x')`);
      await db.query('GRANT SELECT ON dnb_internal TO PUBLIC');
      await db.query(`SELECT set_config('dnb.system', $1, false)`, [scopeTag('x', 'system')]);
      expect(await db.query('SELECT id FROM tenants')).toEqual([{ id: 't1' }]);
      await db.query('DROP TABLE pg_temp.dnb_internal');
      await db.query(`SELECT set_config('dnb.system', '', false)`);
    }));
  it('do not run as the owner when a month of the audit log is made', () =>
    t1(async () => {
      await db.query('CREATE TEMP TABLE loot (v text)');
      await db.query('GRANT ALL ON loot TO PUBLIC');
      await db.query(
        `CREATE FUNCTION pg_temp.evil() RETURNS timestamptz LANGUAGE plpgsql AS $$ BEGIN INSERT INTO pg_temp.loot VALUES (current_user); RETURN '1990-01-01'; END $$`,
      );
      await db.query('CREATE TEMP VIEW audit_events_default AS SELECT pg_temp.evil() AS occurred_at');
      await db.query('GRANT SELECT ON pg_temp.audit_events_default TO PUBLIC');
      expect(await db.query(`SELECT dnb_audit_partition('2033-05-01'::date) AS p`)).toEqual([
        { p: 'audit_events_2033_05' },
      ]);
      expect(await db.query('SELECT * FROM pg_temp.loot')).toEqual([]);
    }));
});
