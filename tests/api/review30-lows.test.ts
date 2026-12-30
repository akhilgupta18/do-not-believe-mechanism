/** Smaller faults of the review of 2026-12-30 that are easy to bring back: each one as it must be, and as it must not. */
import { spawnSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTcp, type AddressInfo, type Socket } from 'node:net';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { postToSink } from '../../apps/api/src/services/auditStream.ts';
import { withoutAddress } from '../../apps/api/src/services/chat.ts';
import { Countries } from '../../apps/api/src/services/countryFile.ts';
import { sendEmail, sending } from '../../apps/api/src/services/email.ts';
import { approvalsVersion, badFilesVersion } from '../../apps/api/src/services/detections.ts';
import { starterFor } from '../../apps/api/src/services/emergencyMode.ts';
import { whoHasAccess } from '../../apps/api/src/services/entitlements.ts';
import { RequestLog, type RequestLine } from '../../apps/api/src/services/requestLog.ts';
import { buildReport, reportSections } from '../../apps/api/src/services/securityReport.ts';
import { securityScore } from '../../apps/api/src/services/securityScore.ts';
import { packet } from '../../apps/api/src/services/signIn/mysqlClient.ts';
import { AnswerTap } from '../../apps/api/src/services/signIn/mysqlGateway.ts';
import { country, countryFile } from '../helpers/countryFile.ts';
import { FakeEdr, FALCON } from '../helpers/fakeEdr.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { Client, createHarness, testDb, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
type Row = Record<string, any>;
let h: Harness;
let ada: Client;
const edr = new FakeEdr();
const q = (sql: string, p: unknown[] = []) => h.db.query<Row>(sql, p as never);
/** With the demo's own rules switched off, and what `during` adds taken away again. */
const onlyMyRules = async (during: () => Promise<void>) => {
  const on = (await q(`SELECT id FROM policies WHERE tenant_id = $1 AND enabled`, [T])).map((x) => x.id);
  await q(`UPDATE policies SET enabled = false WHERE tenant_id = $1`, [T]);
  try {
    await during();
  } finally {
    await q(`UPDATE policies SET enabled = (id = ANY($2)) WHERE tenant_id = $1`, [T, on]);
  }
};
const rule = async (over: object) => {
  const r = await ada.post('/api/policies', { name: 'rule', effect: 'allow', subjects: { everyone: true }, ...over });
  expect(r.status, r.text).toBe(201);
  return r.body.id as string;
};
beforeAll(async () => {
  await edr.start();
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    allowPrivateIdpUrls: true,
    smtpAllowedHosts: ['localhost'],
  });
  ada = new Client(h.app);
  await ada.login('admin');
});
afterAll(async () => {
  edr.stop();
  await h?.close();
});

describe('device integrations', () => {
  it('two computers linked the wrong way round are swapped in one save; one that a third device holds is refused', async () => {
    for (const x of ['h1', 'h2', 'h3']) edr.host(x);
    const { id } = (await ada.post('/api/integrations/connect', { name: 'Falcon', key: FALCON })).body;
    const [a, b, c] = (await q(`SELECT id FROM devices WHERE deleted_at IS NULL ORDER BY id LIMIT 3`)).map((x) => x.id);
    const link = (links: object[]) => ada.post(`/api/integrations/${id}/links`, { links });
    const now = async () =>
      Object.fromEntries(
        (await q(`SELECT id, edr_host_id AS x FROM devices WHERE edr_host_id IS NOT NULL`)).map((r) => [r.id, r.x]),
      );
    const l = (deviceId: string, hostId: string) => ({ deviceId, hostId });
    expect((await link([l(a, 'h1'), l(b, 'h2'), l(c, 'h3')])).status).toBe(200);
    const swap = await link([l(a, 'h2'), l(b, 'h1')]);
    expect(swap.status, swap.text).toBe(200);
    expect(await now()).toEqual({ [a]: 'h2', [b]: 'h1', [c]: 'h3' });
    expect((await link([l(a, 'h3')])).status).toBe(409);
    expect(await now()).toEqual({ [a]: 'h2', [b]: 'h1', [c]: 'h3' });

    // An emergency session may not take away what the service says; an ordinary one may, and the list of computers goes with it.
    const e = (await ada.post('/api/emergency-access', { label: 'e' })).body;
    const k = new Client(h.app);
    await k.get('/api/auth/session');
    const s = await k.post('/api/auth/emergency', {
      organization: e.organization,
      account: e.account,
      password: e.password,
      code: totp(e.totpSecret),
    });
    expect(s.status, s.text).toBe(200);
    const hosts = async () =>
      (await q(`SELECT count(*)::int AS n FROM edr_hosts WHERE integration_id = $1`, [id]))[0]!.n;
    expect((await k.del(`/api/integrations/${id}`)).status).toBe(403);
    expect(await hosts()).toBe(3);
    expect((await ada.del(`/api/integrations/${id}`)).status).toBe(200);
    expect(await hosts()).toBe(0);
  });
  it('a corrected serial number takes what was said about the old one with it', async () => {
    const D = 'dev_alice_mbp';
    const i = (await ada.post('/api/integrations', { name: 'W', kind: 'edr' })).body;
    const off = async (serialNumber: string) => {
      const ts = String(Math.floor(Date.now() / 1000));
      const b = JSON.stringify({ events: [{ type: 'edr.status', device: { serialNumber }, edrRunning: false }] });
      const r = await h.app.inject({
        method: 'POST',
        url: `/hooks/v1/signals/${i.id}`,
        payload: b,
        headers: {
          'content-type': 'application/json',
          'x-dnb-timestamp': ts,
          'x-dnb-signature': 'v1=' + createHmac('sha256', i.secret).update(`${ts}.${b}`).digest('hex'),
        },
      });
      expect(r.statusCode, r.body).toBe(200);
    };
    const said = async () => (await q(`SELECT vendor_edr_running AS v FROM devices WHERE id = $1`, [D]))[0]!.v;
    expect((await ada.patch(`/api/devices/${D}`, { mdmSerial: 'AAA1' })).status).toBe(200);
    await off('AAA1');
    expect(await said()).toBe(false);
    expect((await ada.patch(`/api/devices/${D}`, { mdmSerial: 'AAA1' })).status).toBe(200); // the same: it stays
    expect(await said()).toBe(false);
    expect((await ada.patch(`/api/devices/${D}`, { mdmSerial: 'BBB2' })).status).toBe(200);
    expect(await said()).toBeNull();
  });
});

describe('the security score and the weekly report', () => {
  const unmanaged = async () => (await securityScore(h.app.deps, T)).checks.find((c) => c.key === 'unmanaged')!;
  const high = { applications: ['app_gitlab'] };
  it('counts an app as open to unmanaged computers only where one really gets in', async () => {
    await onlyMyRules(async () => {
      const none = await unmanaged();
      await rule({ subjects: { allAgents: true }, targets: high });
      expect(await unmanaged(), 'a rule for AI agents only').toEqual(none);
      await rule({ targets: high, conditions: { requireManagedDevice: true } });
      expect(await unmanaged(), 'only managed ones').toEqual(none);
      await rule({ targets: high });
      const requireManaged = async (on: boolean) => {
        const r = await ada.patch('/api/settings', { posture: { requireManaged: on }, enforceGuardrails: true });
        expect(r.status, r.text).toBe(200);
      };
      const usual = (await ada.get('/api/settings')).body.settings;
      await requireManaged(true);
      expect(await unmanaged(), 'a healthy computer is asked for, and only managed ones are healthy').toEqual(none);
      await requireManaged(false);
      const { status } = await unmanaged();
      expect(status, 'open to all').not.toBe('pass');
      await rule({ effect: 'deny', targets: high, conditions: { requireManagedDevice: true } });
      expect((await unmanaged()).status, '"block everyone unless managed" closes it').toBe('pass');
      await ada.patch('/api/settings', {
        posture: { requireManaged: usual.posture.requireManaged },
        enforceGuardrails: usual.enforceGuardrails,
      });
    });
  });
  it("shows an agent's refused tool calls, and says how much its lists leave out", async () => {
    const agent = (await ada.post('/api/agents', { name: 'Tool user', description: '' })).body;
    const id = agent.id ?? agent.agent?.id;
    const said = (action: string, result: 'denied' | 'success') =>
      h.app.deps.audit.record({ tenantId: T, actor: { type: 'agent', id, label: 'x' }, action, result });
    for (let i = 0; i < 5; i++) await said('agent.mcp_tool_call', 'denied');
    await said('agent.request', 'success'); // one call that went through is in the log twice
    await said('agent.mcp_tool_call', 'success');
    const r = await buildReport(h.app.deps, T, new Date(Date.now() + 1000));
    expect(r.agents.find((x) => x.name === 'Tool user')).toMatchObject({ requests: 6, refused: 5 });
    const text = (more: object) =>
      JSON.stringify(reportSections({ ...r, unusedApps: [{ name: 'Old' }] as never, more: more as never }));
    expect(text({ people: 0, apps: 7, agents: 0 })).toContain('Old and 7 more');
    expect(text({ people: 0, apps: 0, agents: 0 })).not.toMatch(/and \d+ more/);
    expect(JSON.stringify(reportSections({ ...r, more: undefined }))).not.toMatch(/and \d+ more/); // a report from before
  });
});

describe('policies', () => {
  it('"who has access" on a raw connection: only those whom a rule lets write', async () => {
    const [ssh] = await q(
      `SELECT * FROM applications WHERE tenant_id = $1 AND app_type <> 'web' AND status = 'published' LIMIT 1`,
      [T],
    );
    const count = async () => (await whoHasAccess(h.db, T, [ssh] as never, {})).get(ssh!.id)?.length ?? 0;
    await onlyMyRules(async () => {
      await rule({ targets: { applications: [ssh!.id] }, actions: ['connect', 'read'] });
      expect(await count()).toBe(0);
      await rule({ targets: { applications: [ssh!.id] } });
      expect(await count()).toBeGreaterThan(0);
    });
  });
  it('a rule that limits the tools of agents is deleted only after a recent sign-in', async () => {
    const id = await rule({
      subjects: { allAgents: true },
      targets: { applications: ['app_wiki'] },
      obligations: { mcp: { tools: [{ name: 'read_*' }] } },
    });
    const old = new Client(h.app);
    await old.login('admin');
    const [s] = await q(`SELECT id, created_at FROM user_sessions ORDER BY created_at DESC LIMIT 1`);
    await q(`UPDATE user_sessions SET created_at = now() - interval '3 hours' WHERE id = $1`, [s!.id]);
    authCache(h.db).clear();
    const no = await old.del(`/api/policies/${id}`);
    expect([no.status, no.body.error?.code]).toEqual([403, 'REAUTH_REQUIRED']);
    expect((await ada.del(`/api/policies/${id}`)).status).toBe(200);
  });
  it('approving a request and its line in the log happen together, or not at all', async () => {
    const id = await rule({ targets: { applications: ['app_wiki'] } });
    const ask = () =>
      q(`UPDATE policies SET status = 'requested', enabled = false, created_by = 'usr_admin' WHERE id = $1`, [id]);
    await ask();
    const version = async () => (await q(`SELECT version FROM policies WHERE id = $1`, [id]))[0]!.version;
    const { audit } = h.app.deps;
    const real = audit.record;
    audit.record = (async (e: { action: string }, ...x: never[]) => {
      if (e.action === 'policy.approved') throw new Error('the log is away');
      return real.call(audit, e as never, ...x);
    }) as never;
    const status = async () => (await q(`SELECT status FROM policies WHERE id = $1`, [id]))[0]!.status;
    try {
      expect((await ada.post(`/api/policies/${id}/approve`, { version: await version() })).status).toBe(500);
    } finally {
      audit.record = real;
    }
    expect(await status()).toBe('requested');
    const r = await ada.post(`/api/policies/${id}/approve`, { version: await version() });
    expect(r.status, r.text).toBe(200);
    expect(await status()).toBe('active');
    expect(
      await q(`SELECT 1 FROM audit_events WHERE action = 'policy.approved' AND target_id = $1`, [id]),
    ).toHaveLength(1);
  });
});

it('an address that a provider changed is told to the old address, once', async () => {
  const { resolveFederatedUser } = await import('../../apps/api/src/services/federation.ts');
  const smtp = await new FakeSmtp().start();
  h.app.deps.config.smtpAllowedHosts = [`localhost:${smtp.port}`];
  await q(
    `INSERT INTO email_settings (tenant_id, host, port, security, from_address, from_name) VALUES ($1, 'localhost', $2, 'none', 'it@corp.test', 'IT')`,
    [T, smtp.port],
  );
  await q(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, trust_email_for_linking, allowed_domains) VALUES ('idp_moves', $1, 'Moves', 'oidc', true, 'https://moves.test', 'c', true, '{corp.example}')`,
    [T],
  );
  const come = (email: string) =>
    resolveFederatedUser(h.app.deps, {
      idp: { id: 'idp_moves', tenant_id: T, name: 'Moves' },
      subject: 's1',
      email,
      name: 'Mo',
      emailVerified: true,
      mappedGroups: [],
    });
  try {
    await come('before@corp.example');
    await come('before@corp.example');
    await new Promise((r) => setTimeout(r, 200));
    expect(smtp.mails).toEqual([]);
    await come('after@corp.example');
    await expect.poll(() => smtp.mails.map((m) => m.to)).toEqual([['before@corp.example']]);
    expect(smtp.mails[0]!.text).toMatch(/changed to after@corp\.example/);
  } finally {
    await q(`DELETE FROM email_settings WHERE tenant_id = $1`, [T]);
    await smtp.stop();
  }
});

it('a decommissioned app with a long address gives it to a new one, and can come back at an address that opens', async () => {
  const alias = 'a'.repeat(39) + 'b';
  const app = (name: string) =>
    ada.post('/api/apps', {
      name,
      appType: 'web',
      internalHost: 'long.corp.test',
      publicAlias: alias,
      sensitivity: 'low',
      connectorGroupId: 'cg_hq',
    });
  const old = await app('Long one');
  expect(old.status, old.text).toBeLessThan(300);
  expect((await app('Long two')).status).toBe(409);
  expect((await ada.post(`/api/apps/${old.body.id}/decommission`, { confirmName: 'Long one' })).status).toBe(200);
  expect((await app('Long two')).status).toBeLessThan(300);
  const [now] = await q(`SELECT public_alias AS a FROM applications WHERE id = $1`, [old.body.id]);
  expect(now!.a).toMatch(/^a+-old-[0-9a-f]{8}$/);
  expect(now!.a.length).toBeLessThanOrEqual(alias.length + 2);
});

it('invented session cookies leave no rows of the rate limits behind', async () => {
  const rows = async () => (await q(`SELECT count(*)::int AS n FROM rate_counters`))[0]!.n;
  const before = await rows();
  for (let i = 0; i < 30; i++)
    await h.app.inject({
      url: '/api/portal/apps',
      remoteAddress: `203.0.113.${i + 1}`,
      headers: { cookie: `dnb_session=ses_${'x'.repeat(30)}${i}` },
    });
  await new Promise((r) => setTimeout(r, 1500));
  expect(await rows()).toBe(before);
});

it('of many organizations with nothing to tell, the ones that waited longest come first next time', async () => {
  const { deliverAlerts } = await import('../../apps/api/src/services/alerts.ts');
  const made = await ada.post('/api/settings/alert-channels', {
    kind: 'slack',
    name: 'W',
    url: 'http://127.0.0.1:9/w',
  });
  const { id } = made.body;
  try {
    await q(
      `UPDATE alert_channels SET next_attempt_at = now() - interval '1 day', categories = '{backups}', cursor_seq = (SELECT max(seq) - 1 FROM audit_events WHERE tenant_id = $1) WHERE id = $2`,
      [T, id],
    );
    expect(await deliverAlerts(h.app.deps, id)).toBe(0);
    const [c] = await q(
      `SELECT next_attempt_at > now() - interval '1 minute' AS now FROM alert_channels WHERE id = $1`,
      [id],
    );
    expect(c!.now).toBe(true);
  } finally {
    await ada.del(`/api/settings/alert-channels/${id}`);
  }
});

it('a chat channel: two who both enter a new address of the same service; the second is told', async () => {
  const URL_ = 'http://127.0.0.1:9/';
  const made = await ada.post('/api/settings/alert-channels', { kind: 'slack', name: 'Ops', url: `${URL_}one` });
  expect(made.status, made.text).toBeLessThan(300);
  const at = `/api/settings/alert-channels/${made.body.id}`;
  const { seen } = (await ada.get('/api/settings/alert-channels')).body.items.find((x: Row) => x.id === made.body.id);
  expect((await ada.patch(at, { url: `${URL_}two`, seen })).status).toBe(200);
  expect((await ada.patch(at, { url: `${URL_}three`, seen })).status).toBe(409);
  expect((await ada.del(at)).status).toBe(200);
});

it('a policy saved from an outdated page is refused at once, and leaves no request for a second administrator', async () => {
  const id = await rule({ effect: 'deny', targets: { applications: ['app_wiki'] } });
  const body = { name: 'rule', effect: 'allow', subjects: { everyone: true }, targets: { applications: ['app_wiki'] } };
  await q(`UPDATE policies SET version = version + 1 WHERE id = $1`, [id]); // a colleague's change
  const [p] = await q(`SELECT version FROM policies WHERE id = $1`, [id]);
  const asked = async () => (await q(`SELECT count(*)::int AS n FROM admin_approvals WHERE status = 'pending'`))[0]!.n;
  await q(`UPDATE tenants SET settings = COALESCE(settings, '{}') || '{"fourEyes": true}' WHERE id = $1`, [T]);
  try {
    const before = await asked();
    const no = await ada.patch(`/api/policies/${id}`, { ...body, version: p!.version - 1 });
    expect([no.status, no.body.error?.details?.reason]).toEqual([409, 'POLICY_CHANGED']);
    expect(await asked()).toBe(before);
    const waits = await ada.patch(`/api/policies/${id}`, { ...body, version: p!.version });
    expect(waits.body.error?.code, waits.text).toBe('APPROVAL_REQUIRED');
    expect(await asked()).toBe(before + 1);
  } finally {
    await q(`UPDATE tenants SET settings = settings - 'fourEyes' WHERE id = $1`, [T]);
  }
});

describe('the answers of MySQL', () => {
  const eof = (more: boolean) => Buffer.from([0xfe, 0, 0, more ? 10 : 2, 0]);
  const read = async (messages: Buffer[]) => {
    const seen: string[] = [];
    const tap = new AnswerTap(
      () => true,
      (b) => void seen.push(b.toString('latin1')),
    );
    let out = 0;
    tap.on('data', (d: Buffer) => (out += d.length));
    const all = Buffer.concat(messages);
    for (let i = 0; i < all.length; i += 7) tap.write(all.subarray(i, i + 7));
    await new Promise<void>((r) => tap.end(r));
    expect(out).toBe(all.length); // passed on whole, whatever was read in it
    return seen;
  };
  /** One answer: numbered from 1, and after 255 comes 0. */
  const answer = (bodies: Buffer[]) => bodies.map((b, i) => packet((i + 1) % 256, b));
  it('number 1 in the middle of a long result is a row, not the next answer', async () => {
    const rows = Array.from({ length: 600 }, () => Buffer.from([0, 0xfc]));
    const long = answer([Buffer.from('first'), ...rows, eof(false)]);
    expect(await read([...long, ...answer([Buffer.from('second')])])).toEqual(['first', 'second']);
  });
  it('an answer that ends exactly at number 0 is over; with another result behind it, it is not', async () => {
    const exactly = (more: boolean) =>
      answer([Buffer.from('first'), ...Array.from({ length: 254 }, () => Buffer.from('x')), eof(more)]);
    expect(await read([...exactly(false), ...answer([Buffer.from('second')])])).toEqual(['first', 'second']);
    expect(await read([...exactly(true), packet(1, Buffer.from('more'))])).toEqual(['first']);
  });
});

it('a setting that somebody saves while a pack is applied is kept', async () => {
  const real = h.db.tx;
  const posture = async () => (await ada.get('/api/settings')).body.settings.posture;
  const { requireFirewall } = await posture();
  let done = false;
  // In the moment before the pack's own transaction: after everything the old way had already read.
  h.db.tx = (async (fn: never) => {
    if (!done) {
      done = true;
      const r = await ada.patch('/api/settings', { posture: { requireFirewall: !requireFirewall } });
      expect(r.status, r.text).toBe(200);
    }
    return real.call(h.db, fn);
  }) as never;
  try {
    const r = await ada.post('/api/security/packs/small-company-baseline/apply');
    expect(r.status, r.text).toBe(200);
  } finally {
    h.db.tx = real;
  }
  expect(done).toBe(true);
  expect((await posture()).requireFirewall).toBe(!requireFirewall);
  expect((await posture()).deeper.screenLock.level).toBe('warn'); // and the pack's own part is there too
});

it('the name of an emergency account is only for those who may see the settings', () => {
  expect(starterFor('bg-abcdefgh@break-glass.invalid')).toBe('an emergency account');
  expect(starterFor('ada@corp.test')).toBe('ada@corp.test');
  expect(starterFor(null)).toBeNull();
});

it('a country list from another address counts although it was built earlier; from the same address it does not', async () => {
  const at = (code: string, day: string) =>
    countryFile({ '8.8.8.0/24': country(code) }, { builtAt: new Date(`${day}T00:00:00Z`) });
  let body = at('US', '2026-12-01');
  const w = createServer((_q, r) => void r.end(body));
  await new Promise<void>((r) => w.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(w.address() as AddressInfo).port}`;
  const c = new Countries();
  const sweep = async (path: string) => {
    await q(`UPDATE country_file SET checked_at = 'epoch'`);
    await c.sweep({ db: h.db, config: { geoDb: base + path } } as never);
    return c.countryOf('8.8.8.8');
  };
  try {
    expect(await sweep('/a')).toBe('US');
    body = at('CA', '2026-11-20');
    expect(await sweep('/a')).toBe('US');
    expect(await sweep('/b')).toBe('CA');
  } finally {
    w.close();
    await q(`DELETE FROM country_file`);
  }
});

describe('what goes out', () => {
  it("a webhook's address is taken out of whatever the other side answers", () => {
    const url = 'https://hooks.test/services/T0000001/B0000002/geheimgeheim?key=abcdefgh1';
    for (const said of [
      `Cannot POST ${new URL(url).pathname}`,
      `no ${url}`,
      'bad token geheimgeheim',
      encodeURIComponent(url),
    ])
      expect(withoutAddress(said, url)).not.toMatch(/geheim|T0000001|abcdefgh1/);
    expect(withoutAddress('channel_not_found', url)).toBe('channel_not_found');
  });
  it('a destination that cannot be reached says why', async () => {
    const w = createServer();
    await new Promise<void>((r) => w.listen(0, '127.0.0.1', r));
    const { port } = w.address() as AddressInfo;
    await new Promise((r) => w.close(r));
    const sink = {
      tenant_id: T,
      url: `http://127.0.0.1:${port}/in/geheimgeheim`,
      format: 'ndjson',
      log: 'organization',
      signing_secret_enc: await h.app.deps.keys.encrypt(T, 'audit_sink.signing_secret', 's'),
      auth_header_enc: null,
    };
    const r = await postToSink(h.app.deps, sink as never, []);
    expect(r).toMatchObject({ ok: false, error: expect.stringMatching(/ECONNREFUSED/) });
    expect(r.error).not.toContain('geheim');
  });
  it('a mail that took too long is not delivered after all; one that is quick enough is', async () => {
    const got: string[] = [];
    let wait = 700;
    const open = new Set<Socket>();
    const w = createTcp((s) => {
      open.add(s);
      s.on('error', () => undefined);
      s.write('220 slow\r\n');
      let data = false;
      s.on('data', (d) => {
        const t = d.toString();
        if (data) {
          if (t.includes('\r\n.\r\n')) ((data = false), got.push(t), s.write('250 ok\r\n'));
        } else if (/^DATA/i.test(t)) ((data = true), s.write('354 go\r\n'));
        else if (/^MAIL/i.test(t)) setTimeout(() => s.writable && s.write('250 ok\r\n'), wait);
        else s.write('250 ok\r\n');
      });
    });
    await new Promise<void>((r) => w.listen(0, '127.0.0.1', r));
    const { port } = w.address() as AddressInfo;
    h.app.deps.config.smtpAllowedHosts = [`localhost:${port}`];
    await q(
      `INSERT INTO email_settings (tenant_id, host, port, security, from_address, from_name) VALUES ($1, 'localhost', $2, 'none', 'it@corp.test', 'IT')`,
      [T, port],
    );
    const usual = sending.timeoutMs;
    const send = () =>
      sendEmail(h.app.deps, T, 'test', { to: ['a@corp.test'], subject: 'x', text: 'x', html: 'x' } as never);
    try {
      sending.timeoutMs = 300;
      expect(await send()).toMatchObject({ ok: false });
      await new Promise((r) => setTimeout(r, 900));
      expect(got).toEqual([]);
      wait = 0;
      sending.timeoutMs = usual;
      expect(await send()).toMatchObject({ ok: true });
      expect(got).toHaveLength(1);
    } finally {
      sending.timeoutMs = usual;
      for (const s of open) s.destroy();
      w.close();
      await q(`DELETE FROM email_settings WHERE tenant_id = $1`, [T]);
    }
  });
});

it('the request log: a database that goes away in the middle of a batch makes no line twice, and counts none twice', async () => {
  const stored: string[] = [];
  const lost: number[] = [];
  let away = false;
  const query = async (sql: string, p: unknown[] = []) => {
    if (away) throw new Error('away');
    if (!/INSERT/.test(sql)) return [];
    const ids = [...JSON.stringify(p).matchAll(/req-(\d+)/g)].map((m) => m[1]!);
    if (ids.length > 1) throw new Error('one of them is bad');
    if (ids[0] === '1') throw new Error('this one');
    if (ids[0] === '3' && !stored.includes('3') && !gone) {
      gone = away = true;
      throw new Error('away');
    }
    stored.push(...ids);
    return [];
  };
  let gone = false;
  const log = new RequestLog({
    db: { query } as never,
    audit: { record: async (e: { details: { missing: number } }) => void lost.push(e.details.missing) } as never,
  });
  for (let i = 0; i < 5; i++)
    log.add({
      tenant_id: T,
      at: new Date().toISOString(),
      path: '/',
      method: 'GET',
      request_id: `req-${i}`,
    } as RequestLine);
  await log.flush().catch(() => undefined);
  expect(stored).toEqual(['0', '2']);
  away = false;
  await log.flush();
  expect(stored).toEqual(['0', '2', '3', '4']);
  expect(lost).toEqual([1]);
});

describe('the operator', () => {
  const run = (file: string, args: string[], env: Record<string, string>) => {
    const r = spawnSync(
      process.execPath,
      [fileURLToPath(new URL(`../../apps/api/src/db/${file}`, import.meta.url)), ...args],
      {
        encoding: 'utf8',
        env: { ...process.env, NODE_ENV: 'development', DATABASE_URL: '', DNB_PGLITE_DIR: 'memory://', ...env },
      },
    );
    return { status: r.status, said: r.stdout + r.stderr };
  };
  it('checking the log of an organization that does not exist is an error, not "ok"', () => {
    const r = run('audit-cli.ts', ['verify', 'tnt_typo'], {});
    expect(r.said).toMatch(/There is no organization "tnt_typo"/);
    expect(r.status).toBe(2);
    expect(r.said).not.toMatch(/ok: true|"ok":\s*true/);
  }, 60_000);
  it("the first administrator's address has to be one", async () => {
    const { bootstrapTenant } = await import('../../apps/api/src/db/bootstrap.ts');
    const { migrate } = await import('../../apps/api/src/db/index.ts');
    const { ensureRoles } = await import('../../apps/api/src/db/seed.ts');
    const { db, drop } = await testDb();
    try {
      await migrate(db);
      await ensureRoles(db);
      process.env.DNB_BOOTSTRAP_ADMIN_EMAIL = 'it.example.com';
      await expect(bootstrapTenant(db, h.config)).rejects.toThrow(/not an email address/);
      expect(await db.query(`SELECT 1 FROM users`)).toEqual([]);
      process.env.DNB_BOOTSTRAP_ADMIN_EMAIL = ' IT@Example.com ';
      expect(await bootstrapTenant(db, h.config)).toBe(true);
      expect(await db.query(`SELECT email FROM users`)).toEqual([{ email: 'it@example.com' }]);
    } finally {
      delete process.env.DNB_BOOTSTRAP_ADMIN_EMAIL;
      await drop();
    }
  }, 60_000);
});

it('the server asks PostgreSQL for no MD5 (servers in FIPS mode refuse it); the version of a list is the SHA-256 of it', async () => {
  const files = readdirSync('apps/api/src', { recursive: true, encoding: 'utf8' }).filter(
    (f) => /\.(ts|sql)$/.test(f) && !f.endsWith('.test.ts'),
  );
  expect(files.length).toBeGreaterThan(100);
  for (const f of files) {
    const code = readFileSync(join('apps/api/src', f), 'utf8')
      .replace(/^\s*(--|\/\/|\*|\/\*).*$/gm, '')
      .replace(/\/\*\*.*?\*\//gs, '');
    expect(code, f).not.toMatch(/\bmd5\s*\(|(createHash|createHmac|digest)\([^)]*['"]md5/i);
  }
  const h = await createHarness();
  try {
    const t = (await h.db.one<{ id: string }>(`SELECT id FROM tenants ORDER BY id LIMIT 1`))!.id;
    const of = (x: string) => createHash('sha256').update(x).digest('hex');
    await h.db.query(`DELETE FROM bad_files WHERE tenant_id = $1`, [t]);
    expect(await badFilesVersion(h.db, t)).toBe(of(''));
    const [a, b] = ['a'.repeat(64), 'b'.repeat(64)];
    await h.db.query(`INSERT INTO bad_files (tenant_id, sha256, label) VALUES ($1, $2, 'x'), ($1, $3, 'y')`, [t, b, a]);
    expect(await badFilesVersion(h.db, t)).toBe(of(`${a},${b}`));
    expect(await approvalsVersion(h.db, t)).toMatch(/^[0-9a-f]{64}$/);
  } finally {
    await h.close();
  }
});
