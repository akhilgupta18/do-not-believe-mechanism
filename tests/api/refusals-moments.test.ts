/** Refusals that depend on the moment: someone else was faster, a budget is used up, data is damaged, the other server fails. */
import { randomBytes } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { duplexPair } from 'node:stream';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { Cluster } from '../../apps/api/src/services/cluster.ts';
import { resolveMailServer } from '../../apps/api/src/services/email.ts';
import { linkSessionUser, resolveFederatedUser } from '../../apps/api/src/services/federation.ts';
import { TunnelTimeoutError } from '../../apps/api/src/services/tunnel.ts';
import { CommandTap, mysqlGateway } from '../../apps/api/src/services/signIn/mysqlGateway.ts';
import { firstMessage, message } from '../../apps/api/src/services/signIn/postgresClient.ts';
import { postgresGateway } from '../../apps/api/src/services/signIn/postgresGateway.ts';
import { Recorder, readRecording } from '../../apps/api/src/services/signIn/recorder.ts';
import { Client, createHarness, DEMO_DOMAIN, FakeConnector, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let ada: Client;
let con: FakeConnector;
interface Answer {
  status: number;
  body: any;
}
const no = (r: Answer, status: number, why: RegExp) => {
  expect({ status: r.status, why: r.body?.error?.message }).toEqual({ status, why: expect.stringMatching(why) });
};
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
/** Just before the server runs the statement that starts like this, somebody else does `meanwhile`: once. */
const between = (statement: string, meanwhile: () => Promise<unknown>) => {
  const { db } = h.app.deps;
  let done = false;
  const first = async (sql: unknown) => {
    if (!done && typeof sql === 'string' && sql.trim().startsWith(statement)) {
      done = true;
      await meanwhile();
    }
  };
  const one = db.one.bind(db);
  const query = db.query.bind(db);
  const tx = db.tx.bind(db);
  const spies = [
    vi.spyOn(db, 'one').mockImplementation(async (sql: string, p?: unknown[]) => {
      await first(sql);
      return one(sql, p) as never;
    }),
    vi.spyOn(db, 'query').mockImplementation(async (sql: string, p?: unknown[]) => {
      await first(sql);
      return query(sql, p) as never;
    }),
    // Statements of a transaction: before it begins (inside, the other one would have to wait).
    vi.spyOn(db, 'tx').mockImplementation(async (fn) => {
      if (!done && statement === 'TX') {
        done = true;
        await meanwhile();
      }
      return tx(fn) as never;
    }),
  ];
  return () => {
    for (const s of spies) s.mockRestore();
    expect(done, `"${statement}" was run`).toBe(true);
  };
};
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6, allowPrivateIdpUrls: true });
  con = new FakeConnector(h.app);
  await con.register(h.enrollmentToken);
  await con.heartbeat();
  con.start();
  ada = await as('admin');
});
afterAll(async () => {
  con?.stop();
  await h?.close();
});

describe('somebody else was faster', () => {
  it('roles were changed, a request was approved, an app lost its emergency mode', async () => {
    let end = between('TX', () =>
      h.db.query(
        `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1, 'usr_erin', 'auditor', 'test')`,
        [T],
      ),
    );
    no(await ada.put('/api/users/usr_erin/roles', { roles: ['app_owner'] }), 409, /roles meanwhile/);
    end();
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_erin' AND role_key = 'auditor'`);
    const carol = await as('carol');
    const asked = (
      await carol.post('/api/policies/requests', {
        name: 'Mine',
        effect: 'allow',
        subjects: { groups: ['grp_finance'] },
        targets: { applications: ['app_wiki'] },
      })
    ).body.id as string;
    end = between('TX', () => h.db.query(`UPDATE policies SET status = 'active' WHERE id = $1`, [asked]));
    no(await carol.del(`/api/policies/${asked}`), 409, /decided meanwhile/);
    end();
    await h.db.query(`UPDATE policies SET deleted_at = now() WHERE id = $1`, [asked]);
    await ada.put('/api/apps/app_payroll/emergency/eligible', { eligible: true });
    end = between('UPDATE applications SET emergency_until = GREATEST', () =>
      h.db.query(`UPDATE applications SET emergency_eligible = false WHERE id = 'app_payroll'`),
    );
    no(
      await ada.post('/api/apps/app_payroll/emergency', { reason: 'The EDR service is down', minutes: 30 }),
      409,
      /no longer eligible/,
    );
    end();
  });
  it('an approver sees a request that was changed since', async () => {
    const carol = await as('carol');
    const { id } = (
      await carol.post('/api/policies/requests', {
        name: 'Changing',
        effect: 'allow',
        subjects: { groups: ['grp_finance'] },
        targets: { applications: ['app_wiki'] },
      })
    ).body;
    const { version } = (await h.db.one<{ version: number }>(`SELECT version FROM policies WHERE id = $1`, [id]))!;
    await h.db.query(`UPDATE policies SET version = version + 1 WHERE id = $1`, [id]);
    no(await ada.post(`/api/policies/${id}/approve`, { version }), 409, /was changed since/);
    expect((await ada.post(`/api/policies/${id}/approve`, { version: version + 1 })).status).toBe(200);
  });
  it('the authenticator app was set up again in another tab', async () => {
    const c = await as('erin');
    await h.db.query(`UPDATE users SET mfa_enrolled = false, mfa_secret_enc = NULL WHERE id = 'usr_erin'`);
    await h.db.query(`UPDATE tenants SET updated_at = now()`);
    const s = await c.post('/api/auth/mfa/enroll', {});
    expect(s.status, JSON.stringify(s.body)).toBe(200);
    const secret = (s.body.secret ?? s.body.totpSecret) as string;
    const end = between('UPDATE users SET mfa_secret_enc = $3', () =>
      h.db.query(`UPDATE users SET mfa_pending_secret_enc = 'another' WHERE id = 'usr_erin'`),
    );
    no(await c.post('/api/auth/mfa/enroll/verify', { code: totp(secret) }), 409, /restarted elsewhere/);
    end();
    expect(await h.db.one(`SELECT mfa_enrolled FROM users WHERE id = 'usr_erin'`)).toEqual({ mfa_enrolled: false });
    await h.db.query(`UPDATE users SET mfa_pending_secret_enc = NULL WHERE id = 'usr_erin'`);
  });
  it('a delivery to the log system is under way already', async () => {
    const s = (await ada.post('/api/audit/sinks', { name: 'S', url: 'http://127.0.0.1:9/x' })).body;
    await h.db.query(
      `UPDATE audit_sinks SET lease_owner = 'other', lease_until = now() + interval '1 minute' WHERE id = $1`,
      [s.id],
    );
    no(await ada.post(`/api/audit/sinks/${s.id}/flush`), 409, /already in progress/);
    await ada.del(`/api/audit/sinks/${s.id}`);
  });
  it('an approved change that fails is refused in words, and closed', async () => {
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1, 'usr_alice', 'super_admin', 'test')`,
      [T],
    );
    const alice = await as('alice');
    await ada.patch('/api/settings', { fourEyes: true });
    try {
      const id = (await ada.del('/api/policies/pol_wiki')).body.error.details.approvalId as string;
      await h.db.query(`UPDATE admin_approvals SET request_enc = 'damaged' WHERE id = $1`, [id]);
      const r = await alice.post(`/api/approvals/${id}/approve`);
      expect(r.status).toBe(500);
      expect(r.body.error.message).not.toMatch(/damaged|cipher/i);
      expect(await h.db.one(`SELECT status, note FROM admin_approvals WHERE id = $1`, [id])).toEqual({
        status: 'failed',
        note: expect.stringMatching(/internal error/),
      });
      expect((await ada.get('/api/policies/pol_wiki')).status).toBe(200);
    } finally {
      await h.db.query(`UPDATE tenants SET settings = settings - 'fourEyes', updated_at = now()`);
      await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_alice' AND role_key = 'super_admin'`);
    }
  });
});

describe('budgets and waiting periods', () => {
  it('recovery pauses for the day after fifteen wrong codes, also for a code that would be right', async () => {
    const c = new Client(h.app);
    await c.login('carol', { mfa: false });
    const mine = (await h.db.one<{ id: string }>(
      `SELECT id FROM user_sessions WHERE user_id = 'usr_carol' ORDER BY created_at DESC LIMIT 1`,
    ))!.id;
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, purpose, method, code_hash, expires_at, session_id, code_attempts, status) VALUES ('idc_a', $1, 'usr_carol', 'self_recovery', 'email', 'x', now() + interval '9 minutes', $2, 15, 'cancelled'), ('idc_b', $1, 'usr_carol', 'self_recovery', 'email', 'x', now() + interval '10 minutes', $2, 0, 'pending')`,
      [T, mine],
    );
    const r = await c.post('/api/auth/recovery/code', { code: '123456' });
    expect([r.status, r.body.error.message]).toEqual([
      expect.any(Number),
      expect.stringMatching(/paused|tomorrow|too many|day/i),
    ]);
    expect(await h.db.one(`SELECT status FROM identity_checks WHERE id = 'idc_b'`)).toEqual({ status: 'cancelled' });
    await h.db.query(`DELETE FROM identity_checks WHERE id LIKE 'idc_%'`);
    await h.db.query(`DELETE FROM risk_signals`);
  });
  it("no mail server that answers: a check by email isn't left open", async () => {
    await h.db.query(
      `INSERT INTO email_settings (tenant_id, host, port, security, from_address, from_name) VALUES ($1, 'no-such-mail.invalid', 587, 'starttls', 'it@corp.test', 'IT')`,
      [T],
    );
    try {
      no(
        await ada.post('/api/users/usr_dave/identity-checks', { purpose: 'mfa_reset', method: 'email' }),
        409,
        /could not be sent/,
      );
      expect(
        await h.db.one(`SELECT 1 FROM identity_checks WHERE user_id = 'usr_dave' AND status = 'pending'`),
      ).toBeFalsy();
    } finally {
      await h.db.query(`DELETE FROM email_settings`);
    }
    await expect(
      resolveMailServer({ smtpAllowedHosts: [] }, { host: 'no-such-mail.invalid', port: 587, security: 'starttls' }),
    ).rejects.toThrow(/Could not find/);
    await expect(
      resolveMailServer({ smtpAllowedHosts: [] }, { host: '10.0.0.5', port: 587, security: 'starttls' }),
    ).rejects.toThrow(/internal address/);
  });
  it("an agent without a key, when the organization's budget for agents is used up", async () => {
    const ag = (await ada.post('/api/agents', { name: 'Busy', requireDpop: false })).body;
    await ada.post('/api/policies', {
      name: 'Busy',
      effect: 'allow',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_wiki'] },
    });
    const token = (
      await h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: { grant_type: 'client_credentials' },
        headers: {
          authorization: `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}`,
        },
      })
    ).json().access_token as string;
    const go = () =>
      h.app.inject({
        url: '/',
        headers: { host: 'wiki.apps.localhost:8080', 'proxy-authorization': `Bearer ${token}` },
      });
    expect((await go()).statusCode).toBe(200);
    const { AppError } = await import('../../apps/api/src/lib/errors.ts');
    const spy = vi
      .spyOn(h.app.deps.tenantLimiter, 'check')
      .mockRejectedValue(new AppError('RATE_LIMITED', 'Too many requests of this organization.'));
    try {
      expect((await go()).statusCode).toBe(429);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('identity from outside', () => {
  const idp = { id: 'idp_m', tenant_id: T, name: 'M' };
  beforeAll(async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, claim_mappings, group_mappings, for_guests) VALUES ('idp_m', $1, 'M', 'oidc', true, '{}', '[]', true)`,
      [T],
    );
  });
  it("an address that can't be one; and a provider for guests can't be linked by our own people", async () => {
    for (const email of ['no-address', 'a\r\nb@corp.test'])
      await expect(
        resolveFederatedUser(h.app.deps, {
          idp,
          subject: 's',
          email,
          name: 'X',
          emailVerified: true,
          mappedGroups: [],
        }),
        email,
      ).rejects.toThrow(/can't be used/);
    const sessionId = (await h.db.one<{ id: string }>(
      `SELECT id FROM user_sessions WHERE user_id = 'usr_admin' AND revoked_at IS NULL LIMIT 1`,
    ))!.id;
    await expect(
      linkSessionUser(h.app.deps, { idp, subject: 's', email: `admin@${DEMO_DOMAIN}`, sessionId }),
    ).rejects.toThrow(/for guests only/);
    await h.db.query(`UPDATE identity_providers SET for_guests = false WHERE id = 'idp_m'`);
    await expect(
      resolveFederatedUser(h.app.deps, {
        idp,
        subject: 's',
        email: 'bg-1@break-glass.invalid',
        name: 'X',
        emailVerified: true,
        mappedGroups: [],
      }),
    ).rejects.toThrow(/reserved/);
    await expect(
      linkSessionUser(h.app.deps, { idp, subject: 's', email: 'other@corp.test', sessionId }),
    ).rejects.toThrow(/another address/);
    await expect(
      linkSessionUser(h.app.deps, { idp, subject: 's', email: `admin@${DEMO_DOMAIN}`, sessionId: 'ses_none' }),
    ).rejects.toThrow(/session expired/);
  });
});

describe('damaged or missing data', () => {
  it("a secret under a key nobody has, and one that can't be read", async () => {
    const { keys } = h.app.deps;
    const good = await keys.encrypt(T, 'app.signing_secret', 'x');
    expect(await keys.decrypt(T, 'app.signing_secret', good)).toBe('x');
    await expect(
      keys.decrypt(
        T,
        'app.signing_secret',
        good.replace(/dk_\w+|dek_\w+|key_\w+/, (m) => `${m.slice(0, -1)}${m.endsWith('0') ? '1' : '0'}`),
      ),
    ).rejects.toThrow(/unknown data key|ciphertext|unable|format/i);
    await expect(keys.decrypt(T, 'user.mfa_secret', good)).rejects.toThrow();
    await h.db.query(`UPDATE users SET mfa_secret_enc = 'damaged' WHERE id = 'usr_dave'`);
    await keys.rotateTenant(T);
    await expect(keys.reencryptTenant(T)).rejects.toThrow(/1 secret\(s\) could not be decrypted/);
    await h.db.query(`UPDATE users SET mfa_secret_enc = NULL, mfa_enrolled = false WHERE id = 'usr_dave'`);
    expect(await keys.reencryptTenant(T)).toBe(0);
  });
  it("what was deleted has no secret left, and isn't counted as one that can't be read", async () => {
    const sink = (await ada.post('/api/audit/sinks', { name: 'Gone', url: 'http://127.0.0.1:9/x' })).body.id;
    const edr = (await ada.post('/api/integrations', { name: 'Gone', kind: 'edr' })).body.id;
    for (const u of [`/api/audit/sinks/${sink}`, `/api/integrations/${edr}`])
      expect((await ada.del(u)).status).toBe(200);
    const r = await ada.post('/api/settings/encryption/rotate', {});
    expect(r.status).toBe(200);
    expect(r.body.unreadable).toBe(0);
    expect((await h.app.deps.keys.sweepRetired(0)).failed).toEqual([]);
  });
  it('a recording with a part missing is not shown as whole', async () => {
    const { keys } = h.app.deps;
    const rec = await Recorder.start(h.db, keys, {
      tenantId: T,
      applicationId: 'app_wiki',
      actor: { type: 'user', id: 'usr_alice', label: 'alice' },
      kind: 'ssh',
    });
    const { id } = rec;
    rec.add('out', { d: 'hello' });
    await rec.finish('done');
    const row = await h.db.one<{ id: string; tenant_id: string; key_enc: string; chunks: number }>(
      `SELECT id, tenant_id, key_enc, chunks FROM session_recordings WHERE id = $1`,
      [id],
    );
    expect(row?.chunks).toBeGreaterThan(0);
    expect((await readRecording(h.db, keys, row!, 0, 10)).events.length).toBeGreaterThan(0);
    await expect(readRecording(h.db, keys, { ...row!, chunks: row!.chunks + 1 }, 0, 10)).rejects.toThrow(
      /part of the recording is missing/,
    );
  });
});

describe('another server of DNB', () => {
  let web: Server;
  let status = 200;
  let base = '';
  beforeAll(async () => {
    web = createServer((_q, r) => {
      r.statusCode = status;
      r.setHeader('content-type', 'application/json');
      r.end('{"ok":true,"status":200}');
    });
    await new Promise<void>((r) => web.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${(web.address() as AddressInfo).port}`;
  });
  afterAll(() => {
    web.close();
  });
  it('answers, has no connector any more, is too slow, or fails', async () => {
    const c = new Cluster(h.db, randomBytes(32) as never, base);
    const go = () => c.forwardDispatch(base, 'cg_hq', { kind: 'probe', appId: 'a', host: 'x', port: 1 } as never, 1000);
    expect(await go()).toMatchObject({ ok: true });
    status = 409;
    expect(await go()).toBeNull();
    status = 504;
    await expect(go()).rejects.toMatchObject({ timeout: true });
    status = 500;
    await expect(go()).rejects.toThrow(/HTTP 500/);
    expect(new TunnelTimeoutError('x')).toBeInstanceOf(Error);
  });
  it.skipIf(!process.env.DNB_TEST_PG_URL)('listens only for names that can be one', async () => {
    await expect(h.db.listen('x; DROP TABLE users', () => undefined)).rejects.toThrow(/bad channel/);
  });
});

describe("programs that don't speak the language of the database", () => {
  const settings = { user: 'm', role: 'r', database: 'd', tls: 'off' as const };
  /** What a program gets that begins like this. */
  const gate = async (kind: 'postgres' | 'mysql', first: Buffer) => {
    const [local, program] = duplexPair();
    const got: Buffer[] = [];
    program.on('data', (d: Buffer) => got.push(d));
    const ended = new Promise<string>((r) => {
      const stream = Object.assign(new EventEmitter(), {
        sid: 1,
        connectorId: 'c',
        bytesIn: 0,
        bytesOut: 0,
        write: () => true,
        end: () => undefined,
        pause: () => undefined,
        resume: () => undefined,
      });
      const ctx = {
        local,
        stream,
        open: () => Promise.reject(new Error('unreachable')),
        host: 'db',
        appName: 'DB',
        actorLabel: 'alice@x.test',
        owner: 'o',
        finish: (why: string) => {
          r(why);
          local.end();
        },
        problem: () => undefined,
        record: () => Promise.resolve(undefined),
      };
      (kind === 'postgres' ? postgresGateway : mysqlGateway)(ctx as never, settings, 'secret');
    });
    program.write(first);
    const why = await ended;
    return { why, got: Buffer.concat(got).toString('latin1') };
  };
  it("PostgreSQL: nonsense, an old version, and a database that can't be reached; the password is in none of the answers", async () => {
    const bad = await gate('postgres', Buffer.from([0, 0, 0, 1, 9, 9, 9, 9]));
    expect(bad.got + bad.why).toMatch(/not a PostgreSQL program/);
    const old = await gate('postgres', firstMessage(2 << 16));
    expect(old.got + old.why).toMatch(/protocol is not supported/);
    const down = await gate('postgres', firstMessage(3 << 16, Buffer.from('user\0x\0\0')));
    expect(down.got).toMatch(/Tell your administrator/);
    expect(bad.got + old.got + down.got).not.toMatch(/secret|unreachable/);
    expect(message('E', Buffer.alloc(0)).length).toBe(5);
  });
  it('MySQL: a statement that goes on in a second packet is not passed on unrecorded', async () => {
    const t = new CommandTap(() => true);
    const e = new Promise<Error>((r) => {
      t.on('error', r);
    });
    t.on('data', () => undefined);
    const b = Buffer.alloc(0xffffff + 4, 0x20);
    b.writeUIntLE(0xffffff, 0, 3);
    b[3] = 0;
    b[4] = 3;
    t.write(b);
    expect((await e).message).toMatch(/too long to be recorded/);
  });
});

describe("the operator's second token", () => {
  it("too short, or the same as the first: DNB doesn't start with it", async () => {
    const op = 'op_'.padEnd(48, 'q');
    process.env.DNB_PLATFORM_TOKEN = op;
    try {
      for (const second of ['short', op]) {
        process.env.DNB_PLATFORM_APPROVER_TOKEN = second;
        await expect(createHarness(), second).rejects.toThrow(/DNB_PLATFORM_APPROVER_TOKEN must be/);
      }
    } finally {
      delete process.env.DNB_PLATFORM_TOKEN;
      delete process.env.DNB_PLATFORM_APPROVER_TOKEN;
    }
  });
});
