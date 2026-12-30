/** The smaller findings of the review of 2026-12-23 that touch security, hide something, or lose something. */
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import { PassThrough } from 'node:stream';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';
import { tempDir } from '../helpers/tmp.ts';
import { collectFacts, systemTool } from '../../apps/agent/src/collectors.ts';
import { newerKernel } from '../../apps/agent/src/health.ts';
import { redactQuery, isolatedFile } from '../../apps/api/src/services/proxy/rules.ts';
import { anchorChains } from '../../apps/api/src/services/auditStream.ts';
import { teamsBody } from '../../apps/api/src/services/chat.ts';
import { signInternal, verifyInternal } from '../../apps/api/src/services/cluster.ts';
import { sseFilter } from '../../apps/api/src/services/mcpGateway.ts';
import { securityReportSweep } from '../../apps/api/src/services/securityReport.ts';
import { securityScore } from '../../apps/api/src/services/securityScore.ts';
import { Connector } from '../../apps/connector/src/connector.ts';
import { isReadOnlySql, parseNaturalPolicy } from '../../packages/policy/src/index.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let fc: FakeConnector;
let admin: Client;
const smtp = new FakeSmtp();
let answer: { headers: Record<string, string>; body: string } = {
  headers: { 'content-type': 'text/html' },
  body: 'ok',
};
let seen: { method?: string; body: string }[] = [];
const as = async (n: string) => {
  const c = new Client(h.app);
  await c.login(n);
  return c;
};
const audited = async (action: string, like = '') =>
  (
    await h.db.query<{ x: string }>(
      `SELECT concat(reason, ' ', details::text) AS x FROM audit_events WHERE action = $1`,
      [action],
    )
  ).filter((r) => r.x.includes(like)).length;
beforeAll(async () => {
  await smtp.start();
  h = await createHarness({ smtpAllowedHosts: [`localhost:${smtp.port}`] });
  fc = new FakeConnector(h.app, (job) => {
    const j = job as { method?: string; bodyB64?: string };
    seen.push({ method: j.method, body: j.bodyB64 ? Buffer.from(j.bodyB64, 'base64').toString() : '' });
    return { ok: true, status: 200, ...answer };
  });
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = await as('admin');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
  await smtp.stop();
});
beforeEach(() => {
  seen = [];
  answer = { headers: { 'content-type': 'text/html' }, body: 'ok' };
});

describe('what goes through the gateway', () => {
  it('a query in the body of a GET reaches the app', async () => {
    const c = await as('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await c.openApp('app_grafana');
    const r = await h.app.inject({
      method: 'GET',
      url: '/_search',
      payload: '{"query":1}',
      headers: {
        host: 'grafana.apps.localhost:8080',
        'content-type': 'application/json',
        cookie: [...c.cookies].map(([k, v]) => `${k}=${v}`).join('; '),
      },
    });
    expect(r.statusCode).toBe(200);
    expect(seen.at(-1)).toEqual({ method: 'GET', body: '{"query":1}' });
  });
  it('isolated mode lets pages through, and nothing a browser would save', () => {
    for (const t of [
      'text/html; charset=utf-8',
      'text/css',
      'image/png',
      'font/woff2',
      'application/json',
      'video/mp4',
      'application/javascript',
    ])
      expect(isolatedFile({ 'content-type': t }), t).toBe(false);
    for (const t of ['binary/octet-stream', 'x-zip/x', 'text/csv', 'image/vnd.dwg', 'application/pdf'])
      expect(isolatedFile({ 'content-type': t }), t).toBe(true);
    expect(isolatedFile({ 'content-length': '12' })).toBe(true);
    expect(isolatedFile({ location: '/x' })).toBe(false);
  });
  it('a tool list behind a byte order mark is filtered too', async () => {
    const f = sseFilter({ tools: [{ name: 'ok' }] });
    const out: Buffer[] = [];
    f.on('data', (d: Buffer) => out.push(d));
    const src = new PassThrough();
    src.pipe(f);
    src.end(
      `\uFEFFdata: ${JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'ok' }, { name: 'secret' }] } })}\n\n`,
    );
    await new Promise((r) => f.on('end', r));
    const text = Buffer.concat(out).toString();
    expect(text).toContain('ok');
    expect(text).not.toContain('secret');
  });
  it('the server log gets the names of query parameters, never their values', () => {
    expect(redactQuery('/cb?code=abc&state=x')).toBe('/cb?code=…&state=…');
  });
  it('the fallback path ends with an app that trickles for ever or switches protocols', async () => {
    const app = createServer((q, r) => {
      if (q.url === '/drip') {
        r.writeHead(200);
        const t = setInterval(() => r.write('.'), 100);
        r.on('close', () => clearInterval(t));
      }
    });
    app.on('upgrade', () => undefined);
    app.on('connection', (s) => {
      s.once('data', (d) => {
        if (String(d).startsWith('GET /switch'))
          s.write('HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: x\r\n\r\n');
      });
    });
    await new Promise<void>((r) => app.listen(0, '127.0.0.1', () => r()));
    const k = new Connector({
      controlPlaneUrl: 'http://127.0.0.1:1',
      stateDir: tempDir('k-'),
      log: () => undefined,
    }) as unknown as { forward(j: object): Promise<{ ok: boolean; error?: string }> };
    const go = (path: string) =>
      k.forward({
        target: { host: '127.0.0.1', port: (app.address() as { port: number }).port, protocol: 'http' },
        method: 'GET',
        path,
      });
    expect((await go('/switch')).ok).toBe(false);
    const real = globalThis.setTimeout;
    const spy = vi
      .spyOn(globalThis, 'setTimeout')
      .mockImplementation(((f: () => void, ms?: number, ...a: unknown[]) =>
        real(f, ms === 60_000 ? 400 : ms, ...(a as []))) as never);
    try {
      expect(await go('/drip')).toMatchObject({ ok: false, error: 'upstream timed out' });
    } finally {
      spy.mockRestore();
      app.closeAllConnections();
      app.close();
    }
  });
});

it('a call between replicas is good for the replica it was meant for only', () => {
  const key = Buffer.alloc(32, 1);
  const headers = signInternal(key, 'POST', '/x', '{}', undefined, undefined, 'http://10.0.0.1:8080/');
  expect(verifyInternal(key, 'POST', '/x', '{}', headers, 'http://10.0.0.1:8080')).toBe(true);
  expect(verifyInternal(key, 'POST', '/x', '{}', headers, 'http://10.0.0.2:8080')).toBe(false);
});

describe('nothing happens unrecorded', () => {
  it('an administrator cannot go on guessing emailed codes, day in, day out', async () => {
    await admin.put('/api/settings/email', {
      host: 'localhost',
      port: smtp.port,
      security: 'none',
      fromAddress: 'it@corp.test',
      fromName: 'IT',
    });
    let last = 0;
    for (let i = 0; i < 11; i++)
      last = (await admin.post('/api/users/usr_erin/identity-checks', { purpose: 'password_reset', method: 'email' }))
        .status;
    expect(last).toBe(409);
    expect(await audited('identity_check.started', 'emailed codes in a day')).toBe(1);
    expect(
      (
        await admin.post('/api/users/usr_erin/identity-checks', {
          purpose: 'password_reset',
          method: 'second_admin',
          justification: 'seen in person today',
        })
      ).status,
    ).toBe(201);
  });
  it('a code for a locked account is recorded', async () => {
    const k = new Client(h.app);
    await k.login('dave', { mfa: false });
    await h.db.query(`UPDATE users SET mfa_locked_until = now() + interval '5 minutes' WHERE id = 'usr_dave'`);
    expect((await k.post('/api/auth/mfa', { code: '000000' })).status).toBe(401);
    expect(await audited('auth.mfa_challenge', 'the account is locked')).toBe(1);
    await h.db.query(`UPDATE users SET mfa_locked_until = NULL WHERE id = 'usr_dave'`);
  });
  it('one organization in trouble does not cost the others their anchor', async () => {
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_a', 'A', 'a')`);
    const { audit } = h.app.deps;
    await audit.record({ tenantId: 'tnt_a', actor: { type: 'system' }, action: 'x.y', result: 'info' });
    const real = audit.record.bind(audit);
    const spy = vi
      .spyOn(audit, 'record')
      .mockImplementation((e, t) =>
        e.action === 'audit.anchor' && e.tenantId === T ? Promise.reject(new Error('boom')) : real(e, t),
      );
    const quiet = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      expect(await anchorChains(h.app.deps)).toBe(1);
    } finally {
      spy.mockRestore();
      quiet.mockRestore();
    }
    expect(
      await h.db.query(`SELECT 1 FROM audit_events WHERE tenant_id = 'tnt_a' AND action = 'audit.anchor'`),
    ).toHaveLength(1);
  });
});

describe('devices', () => {
  it('"not compliant" counts although the version beside it can\'t be read, and refused events are recorded', async () => {
    const i = (await admin.post('/api/integrations', { name: 'MDM', kind: 'mdm' })).body as {
      id: string;
      secret: string;
    };
    const raw = JSON.stringify({
      events: [
        {
          type: 'device.compliance',
          device: { id: 'dev_alice_mbp' },
          compliant: false,
          osVersion: 'macOS 14.5 (23F79)',
        },
        { type: 'edr.status', device: { id: 'dev_alice_mbp' }, edrRunning: true },
      ],
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const r = await h.app.inject({
      method: 'POST',
      url: `/hooks/v1/signals/${i.id}`,
      payload: raw,
      headers: {
        'content-type': 'application/json',
        'x-dnb-timestamp': ts,
        'x-dnb-signature': `v1=${createHmac('sha256', i.secret).update(`${ts}.${raw}`).digest('hex')}`,
      },
    });
    expect(r.json().results).toMatchObject([
      { status: 'applied', message: expect.stringContaining('osVersion was ignored') },
      { status: 'not_allowed' },
    ]);
    expect(
      await h.db.one<{ c: boolean; v: string }>(
        `SELECT mdm_compliant AS c, os_version AS v FROM devices WHERE id = 'dev_alice_mbp'`,
      ),
    ).toEqual({ c: false, v: '26.1' });
    expect(await audited('integration.rejected', '1 event(s) could not be used')).toBe(1);
    await admin.del(`/api/integrations/${i.id}`);
  });
  it('an hours-old session marks no device as managed', async () => {
    const old = await as('admin');
    await h.db.query(`UPDATE user_sessions SET created_at = now() - interval '5 hours' WHERE user_id = 'usr_admin'`);
    expect((await old.patch('/api/devices/dev_bob_thinkpad', { managed: true })).body.error?.code).toBe(
      'REAUTH_REQUIRED',
    );
    expect((await old.patch('/api/devices/dev_bob_thinkpad', { mdmSerial: 'S' })).body.error?.code).toBe(
      'REAUTH_REQUIRED',
    );
    admin = await as('admin');
  });
  it('a disk is encrypted only if every part of it is; a Debian upgrade waiting for a restart is seen; tools are called by their place', async () => {
    const disk = async (parts: Record<string, string>) =>
      (
        await collectFacts('linux', {
          run: async () => ({ ok: false, out: '' }),
          read: (f: string) =>
            f === '/proc/self/mounts' ? '/dev/dm-0 / ext4 rw 0 0\n' : (parts[f.split('/')[3]!] ?? null),
          list: (d: string) => (d === '/sys/block/dm-0/slaves' ? Object.keys(parts) : []),
          exists: () => false,
          realpath: (f: string) => f,
        } as never)
      ).diskEncrypted;
    expect(await disk({ 'dm-1': 'CRYPT-LUKS2-x', 'dm-2': 'CRYPT-LUKS2-y' })).toBe(true);
    expect(await disk({ 'dm-1': 'CRYPT-LUKS2-x', sdb: '' })).toBe(false);
    expect(newerKernel('6.1.0-21-amd64', ['6.12.43+deb13-amd64'])).toBe('6.12.43+deb13-amd64');
    expect(newerKernel('6.1.0-21-amd64', ['6.12.43+deb13-cloud-amd64'])).toBeUndefined();
    expect(systemTool('powershell.exe', 'win32')).toMatch(/System32\\WindowsPowerShell\\v1\.0\\powershell\.exe$/);
    expect(systemTool('certutil', 'win32')).toMatch(/System32\\certutil\.exe$/);
    expect(systemTool('fdesetup', 'darwin')).toBe('/usr/bin/fdesetup');
    expect(systemTool('nft', 'linux')).toBe('nft');
    expect(systemTool('sh', 'win32')).toBe('sh'); // only the tools we know to be there
    const { readFileSync } = await import('node:fs');
    const src = ['collectors', 'browserCert', 'cli']
      .map((f) => readFileSync(`apps/agent/src/${f}.ts`, 'utf8'))
      .join('\n');
    for (const t of ['powershell.exe', 'netsh', 'certutil', 'rundll32']) {
      expect(src, t).toContain(`'${t}'`);
      expect(systemTool(t, 'win32'), t).toContain('System32');
    }
  });
});

describe('rules', () => {
  const say = (t: string) =>
    parseNaturalPolicy(t, { groups: [{ id: 's', name: 'Sales' }], apps: [{ id: 'g', name: 'GitLab' }] });
  it.each([
    ['Block Sales to access GitLab from KP, ir', /"ir" was not used/],
    ['Block Sales to access GitLab from UK', /write GB/],
    ['Block Sales to access GitLab from XQ', /not a country code/],
    ['Allow Sales to access GitLab from no managed devices with MFA from DE', /Not understood: "no"/],
    ['Block Sales to access GitLab read-only', /A block refuses everything/],
  ])('%s is not taken for something else', (t, why) => {
    const r = say(t);
    expect(r.ok).toBe(false);
    expect(r.warnings.join()).toMatch(why);
  });
  it('plain sentences still work', () => {
    for (const t of [
      'Block Sales to access GitLab from KP, IR',
      'Allow Sales to access GitLab from managed devices with MFA from DE and FR',
    ])
      expect(say(t), t).toMatchObject({ ok: true, warnings: [] });
  });
  it('SQL that runs SQL given as text is not read-only', () => {
    for (const f of ['ts_rewrite', 'crosstab', 'xpath_table'])
      expect(isReadOnlySql(`SELECT ${f}('a', 'SELECT setval(1)')`), f).toBe(false);
  });
  it('roles are saved over the ones the page showed only', async () => {
    expect(
      (await admin.put('/api/users/usr_dave/roles', { roles: ['user'], was: ['user'] })).body.error?.details?.reason,
    ).toBe('ROLES_CHANGED');
    expect(
      (await admin.put('/api/users/usr_dave/roles', { roles: ['auditor'], was: ['user', 'auditor'] })).status,
    ).toBe(200);
  });
  it('extending emergency mode never shortens it', async () => {
    await admin.put('/api/apps/app_grafana/emergency/eligible', { eligible: true });
    const on = async (minutes: number) =>
      Date.parse(
        (await admin.post('/api/apps/app_grafana/emergency', { minutes, reason: 'EDR vendor is down' })).body.until,
      );
    const first = await on(240);
    expect(await on(30)).toBe(first);
    await admin.del('/api/apps/app_grafana/emergency');
  });
});

describe('keys and the database', () => {
  it('a key destroyed while the master key is changed stays destroyed', async () => {
    const { createDb, migrate } = await import('../../apps/api/src/db/index.ts');
    const { Keyring, providerFromEnv } = await import('../../apps/api/src/services/keys.ts');
    const db = await createDb({});
    await migrate(db);
    const old = new Keyring(db, providerFromEnv(Buffer.alloc(32, 1)));
    await old.systemSecret('x');
    const provider = providerFromEnv(Buffer.alloc(32, 2));
    provider.unwrap = async () => {
      await db.query(`UPDATE data_keys SET status = 'destroyed', wrapped_key = NULL`);
      return Buffer.alloc(32, 9);
    };
    await new Keyring(db, provider).rotateKek();
    expect(await db.query(`SELECT status, wrapped_key FROM data_keys`)).toEqual([
      { status: 'destroyed', wrapped_key: null },
    ]);
    expect(await db.enableRls()).toBe(true);
    for (const t of ['schema_migrations', 'roles'])
      await expect(db.query(`DELETE FROM ${t}`), t).rejects.toThrow(/permission denied/);
    await db.close();
  });
});

describe('alerts and reports', () => {
  it('the score counts alerts only if they can be sent, and signals about nobody in particular', async () => {
    const check = async (k: string) =>
      (await securityScore(h.app.deps, T, { now: new Date() })).checks.find((c) => c.key === k)!;
    const was = await h.db.query(`SELECT * FROM email_settings`);
    expect(was).toHaveLength(1);
    expect((await check('alerts')).credit).toBe(1);
    await h.db.query(`UPDATE alert_channels SET failures = 3`);
    expect((await check('alerts')).credit).toBe(0);
    await h.db.query(`UPDATE alert_channels SET failures = 0`);
    await h.db.query(
      `INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source, created_at) VALUES ('risk_a', $1, 'agent_anomaly', 'critical', 'Agent "X" suspended', 'platform', now() - interval '10 days')`,
      [T],
    );
    expect((await check('risk')).detail).toContain('open for more than a week');
  });
  it('a weekly report the mail server did not take is sent later that day', async () => {
    const slot = new Date();
    slot.setUTCMinutes(0, 0, 0);
    await admin.put('/api/security/reports/schedule', {
      enabled: true,
      weekday: slot.getUTCDay(),
      hourUtc: slot.getUTCHours(),
    });
    await h.db.query(
      `UPDATE tenants SET settings = jsonb_set(settings, '{securityReport,changedAt}', '"2026-01-01T00:00:00Z"') WHERE settings ? 'securityReport'`,
    );
    authCache(h.db).clear(); // chosen long ago
    const run = () => securityReportSweep(h.app.deps, new Date(slot.getTime() + 60_000));
    smtp.mails = [];
    smtp.down = true;
    await run();
    expect(smtp.mails).toEqual([]);
    smtp.down = false;
    await run();
    expect(smtp.mails).toEqual([]); // not at once…
    await h.db.query(`UPDATE security_reports SET created_at = now() - interval '2 hours'`);
    await run();
    expect(smtp.mails.length).toBeGreaterThan(0);
    const n = smtp.mails.length; // …but an hour later
    await h.db.query(`UPDATE security_reports SET created_at = now() - interval '2 hours'`);
    await run();
    expect(smtp.mails).toHaveLength(n);
  });
  it('a Teams message fits, whatever the names look like', () => {
    const b = teamsBody({
      title: 'x',
      intro: 'x',
      items: Array.from({ length: 21 }, () => ({ title: '名'.repeat(300), detail: '字'.repeat(900) })),
      button: { label: 'Open', url: 'https://x.example' },
    });
    expect(Buffer.byteLength(JSON.stringify(b))).toBeLessThanOrEqual(25_000);
  });
});

it('SCIM: a DELETE that says JSON but sends none, and a filter by an odd name', async () => {
  const headers = {
    authorization: `Bearer ${(await admin.post('/api/scim-tokens', { name: 's' })).body.token as string}`,
    'content-type': 'application/json',
  };
  const id = (
    await h.app.inject({
      method: 'POST',
      url: '/scim/v2/Users',
      headers,
      payload: JSON.stringify({ userName: 'bye@demo.dnb.local' }),
    })
  ).json().id as string;
  expect(
    (
      await h.app.inject({
        method: 'GET',
        url: `/scim/v2/Users?filter=${encodeURIComponent('constructor eq "x"')}`,
        headers,
      })
    ).statusCode,
  ).toBe(400);
  expect((await h.app.inject({ method: 'DELETE', url: `/scim/v2/Users/${id}`, headers })).statusCode).toBe(204);
});
