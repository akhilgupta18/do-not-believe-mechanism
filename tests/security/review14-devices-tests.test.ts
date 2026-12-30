/**
 * Steps 4 and 5 of the 2026-12-15 review: device and connector fixes, and the attacks the tests did not prove before.
 */
import { newCsr } from '../helpers/deviceKey.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  Client,
  createHarness,
  enrollmentCode,
  inviteToken,
  type Harness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
} from '../helpers/harness.ts';
import { isPrivateAddress } from '../../apps/api/src/lib/ssrf.ts';
import { MAX_APPROVALS } from '../../apps/api/src/services/detections.ts';

const T = 'tnt_demo0000000000000000000000000';
const OP = 'op_'.padEnd(48, 'q');
let h: Harness;
let admin: Client;
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  await h?.close();
});

describe('outbound addresses', () => {
  it('IPv4-translated IPv6 (::ffff:0:a.b.c.d) and the old 6to4 relay range count as private', () => {
    for (const ip of ['::ffff:0:127.0.0.1', '::ffff:0:7f00:1', '::ffff:0:169.254.169.254', '192.88.99.1'])
      expect(isPrivateAddress(ip), ip).toBe(true);
    for (const ip of ['8.8.8.8', '::ffff:8.8.8.8', '2606:4700::1111']) expect(isPrivateAddress(ip), ip).toBe(false);
  });
});

describe('startup approvals', () => {
  it('approvals at the same time never pass the limit together', async () => {
    const entries = [1, 2, 3, 4].map((n) => ({
      kind: 'scheduled job',
      path: `/etc/cron.d/race${n}`,
      sha256: String(n).repeat(64),
    }));
    await h.db.query(`UPDATE devices SET health = $2 WHERE tenant_id = $1 AND id = 'dev_alice_mbp'`, [
      T,
      JSON.stringify({ startupEntries: { added: entries } }),
    ]);
    await h.db.query(
      `INSERT INTO approved_startup_entries (tenant_id, id, path, sha256, kind) SELECT $1, 'sua_fill' || g, '/etc/cron.d/fill' || g, lpad(g::text, 64, '0'), 'scheduled job' FROM generate_series(1, $2::int) g`,
      [T, MAX_APPROVALS - 1],
    );
    const rs = await Promise.all(
      entries.map((e) =>
        admin.post('/api/devices/dev_alice_mbp/startup-entries/approve', { path: e.path, sha256: e.sha256 }),
      ),
    );
    expect(rs.filter((r) => r.status === 200)).toHaveLength(1);
    expect(
      (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM approved_startup_entries WHERE tenant_id = $1`, [
        T,
      ]))!.n,
    ).toBe(MAX_APPROVALS);
    await h.db.query(`DELETE FROM approved_startup_entries WHERE tenant_id = $1`, [T]);
  });
});

describe('device claim links', () => {
  it('come with the console address, which the agent may open as well as its own', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    const { code, verifier } = await enrollmentCode(alice);
    const r = await h.app.inject({
      method: 'POST',
      url: '/api/device-agent/enroll',
      payload: {
        csr: await newCsr(),
        code,
        verifier,
        name: 'Claim test',
        osType: 'macos',
        osVersion: '26.1',
        diskEncrypted: true,
        edrRunning: true,
        firewallEnabled: true,
      },
    });
    if (r.statusCode !== 201 && r.statusCode !== 200) throw new Error(r.body);
    expect(r.json()).toMatchObject({
      webOrigin: h.config.webOrigin,
      claimUrl: expect.stringMatching(new RegExp(`^${h.config.webOrigin}/portal/device/claim#dnbcl_`)),
    });
  });
});

describe('administrators are protected from provisioning, whatever their role', () => {
  it('SCIM cannot change an auditor or an app owner, nor their group memberships', async () => {
    const token = (await admin.post('/api/scim-tokens', { name: 'Roles' })).body.token;
    const scim = (method: string, url: string, body?: unknown) =>
      h.app.inject({
        method: method as 'GET',
        url: `/scim/v2${url}`,
        payload: body as object,
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
      });
    for (const id of ['usr_dave', 'usr_carol']) {
      const r = await scim('PATCH', `/Users/${id}`, { Operations: [{ op: 'replace', path: 'active', value: false }] });
      expect(r.statusCode, id).toBe(403);
    }
    expect(
      await h.db.one(
        `SELECT count(*)::int AS n FROM users WHERE id IN ('usr_dave', 'usr_carol') AND status = 'active'`,
      ),
    ).toEqual({ n: 2 });
    const g = (
      await scim('POST', '/Groups', {
        displayName: 'Roles group',
        members: [{ value: 'usr_dave' }, { value: 'usr_bob' }],
      })
    ).json();
    expect(
      await h.db.query(`SELECT user_id FROM group_memberships WHERE group_id = $1 ORDER BY user_id`, [g.id]),
    ).toEqual([{ user_id: 'usr_bob' }]);
  });
  it("a SCIM token of one organization cannot touch another organization's people or groups", async () => {
    const t = await h.app.inject({
      method: 'POST',
      url: '/platform/v1/tenants',
      payload: { name: 'Initech', slug: 'initech', adminEmail: 'root@initech.test' },
      headers: { authorization: `Bearer ${OP}` },
    });
    expect(t.statusCode, t.body).toBe(201);
    const root = new Client(h.app);
    await root.get('/api/auth/session');
    expect(
      (
        await root.post('/api/auth/accept-invite', {
          token: inviteToken(t.json().adminInviteUrl),
          password: 'Initech-Passw0rd-123',
        })
      ).status,
    ).toBe(200);
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa', created_at = now() WHERE tenant_id = $1`, [
      t.json().id,
    ]);
    const other = (await root.post('/api/scim-tokens', { name: 'Initech IdP' })).body.token;
    const scim = (method: string, url: string, body?: unknown) =>
      h.app.inject({
        method: method as 'GET',
        url: `/scim/v2${url}`,
        payload: body as object,
        headers: { authorization: `Bearer ${other}`, 'content-type': 'application/scim+json' },
      });
    expect(
      (await scim('PATCH', '/Users/usr_bob', { Operations: [{ op: 'replace', path: 'active', value: false }] }))
        .statusCode,
    ).toBe(404);
    expect((await scim('PUT', '/Users/usr_bob', { userName: 'bob@initech.test', active: false })).statusCode).toBe(404);
    expect((await scim('DELETE', '/Users/usr_bob')).statusCode).toBe(404);
    expect(
      (
        await scim('PATCH', '/Groups/grp_engineering', {
          Operations: [{ op: 'add', path: 'members', value: [{ value: 'usr_bob' }] }],
        })
      ).statusCode,
    ).toBe(404);
    expect(await h.db.one(`SELECT status, deleted_at IS NULL AS live FROM users WHERE id = 'usr_bob'`)).toEqual({
      status: 'active',
      live: true,
    });
  });
});

describe('the password lock under a burst', () => {
  it('the right password in the middle of many wrong ones does not undo the lock', async () => {
    await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_bob'`);
    const go = async (password: string) => {
      const c = new Client(h.app);
      await c.get('/api/auth/session');
      return (await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password })).status;
    };
    await Promise.all(Array.from({ length: 12 }, (_, i) => go(`wrong-password-${i}`)));
    // Nothing wrong comes after it that could set the lock again.
    expect(await go(DEMO_PASSWORD)).toBe(401);
    expect(await h.db.one(`SELECT locked_until > now() AS locked FROM users WHERE id = 'usr_bob'`)).toEqual({
      locked: true,
    });
    await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_bob'`);
  });
});
