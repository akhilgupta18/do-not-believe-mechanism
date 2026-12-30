/**
 * Full review 2026-12-09, step 3: reliability fixes (stream tests are in apps/api/src/services/streams.test.ts,
 * EDR spoofing in apps/agent/src/collectors.test.ts).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { WebStreamAgents } from '../../apps/api/src/services/webStream.ts';
import { SharedRateLimiter } from '../../apps/api/src/services/rateLimit.ts';
import { clearCaCache, getCa } from '../../apps/api/src/services/deviceCa.ts';
import { verifyPassword } from '../../apps/api/src/lib/crypto.ts';
import { isRevocation } from '../../apps/connector/src/connector.ts';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';

let h: Harness;
let admin: Client;
let tenant = '';
const dirs: string[] = [];
beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
  tenant = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_admin'`))!.tenant_id;
});
afterAll(async () => {
  await h?.close();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

describe('data path', () => {
  it('#1 the idle sweep never cuts a transfer that is still running', () => {
    const pools = new WebStreamAgents(async () => {
      throw new Error('not used');
    }, 1000);
    try {
      const agent = pools.get('grp', 'app', 'h', 80, false, 'usr_x')!;
      (agent.sockets as Record<string, unknown[]>)['h:80:'] = [{}]; // a download in progress
      pools.sweep(Date.now() + 60_000);
      expect(pools.size).toBe(1);
      delete (agent.sockets as Record<string, unknown[]>)['h:80:']; // finished
      pools.sweep(Date.now() + 120_000);
      expect(pools.size).toBe(0);
    } finally {
      pools.close();
    }
  });
});

describe('server internals', () => {
  it('#4 one organization whose secrets cannot be re-encrypted does not stop the clean-up', async () => {
    const keys = h.app.deps.keys;
    await keys.rotateTenant(tenant); // leaves a retired key behind
    const original = keys.reencryptTenant.bind(keys);
    (keys as unknown as { reencryptTenant: (t: string) => Promise<number> }).reencryptTenant = async (t) => {
      if (t === tenant) throw new Error('unreadable secret');
      return original(t);
    };
    try {
      const r = await keys.sweepRetired(0);
      expect(r.failed).toEqual([tenant]);
    } finally {
      (keys as unknown as { reencryptTenant: unknown }).reencryptTenant = original;
    }
  });

  it('#5 hits counted while a flush is writing them still count', async () => {
    let release!: (v: unknown) => void;
    const hanging = new Promise((r) => {
      release = r;
    });
    const fakeDb = {
      query: () => hanging.then(() => []),
      one: async () => undefined,
      exec: async () => undefined,
      tx: async (f: (t: unknown) => unknown) => f(fakeDb),
      ping: async () => true,
      close: async () => undefined,
      enableRls: async () => false,
      listen: async () => async () => undefined,
      driver: 'pg',
      rls: false,
    } as never;
    const rl = new SharedRateLimiter(fakeDb, 60_000);
    expect(rl.take('k', 2)).toBe(true);
    expect(rl.take('k', 2)).toBe(true);
    const flushing = rl.flush(); // the write hangs
    expect(rl.take('k', 2)).toBe(false); // before the fix: allowed again
    release(undefined);
    await flushing;
  });

  it('#6 the decrypted device CA key is cached briefly, and cleared for a shredded organization', async () => {
    const keys = h.app.deps.keys;
    let decrypts = 0;
    const original = keys.decrypt.bind(keys);
    (keys as unknown as { decrypt: typeof original }).decrypt = async (...a: Parameters<typeof original>) => {
      decrypts++;
      return original(...a);
    };
    try {
      clearCaCache();
      await getCa(h.db, keys, tenant);
      await getCa(h.db, keys, tenant);
      expect(decrypts).toBe(1);
      clearCaCache(tenant);
      await getCa(h.db, keys, tenant);
      expect(decrypts).toBe(2);
    } finally {
      (keys as unknown as { decrypt: typeof original }).decrypt = original;
    }
  });

  it('#7 a stored password hash of the wrong length is a wrong password, not a crash', async () => {
    expect(await verifyPassword('anything', 'scrypt$16384$8$1$c2FsdHNhbHQ=$c2hvcnQ=')).toBe(false);
  });

  it('#8 an idle MFA sign-in does not count as "still signed in" (it could never approve)', async () => {
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_erin'`);
    const erin = new Client(h.app);
    await erin.login('erin');
    expect((await admin.get('/api/users/usr_erin/identity-check-methods')).body.device.available).toBe(true);
    await h.db.query(
      `UPDATE user_sessions SET last_seen_at = now() - interval '3 hours' WHERE user_id = 'usr_erin' AND revoked_at IS NULL`,
    );
    expect((await admin.get('/api/users/usr_erin/identity-check-methods')).body.device.available).toBe(false);
  });
});

describe("agents and connectors keep running through a proxy's 401", () => {
  it('#10 the connector stops only on a real revocation', () => {
    expect(
      isRevocation({ error: { code: 'UNAUTHENTICATED', details: { reason: 'CONNECTOR_CREDENTIAL_REVOKED' } } }),
    ).toBe(true);
    expect(isRevocation({ error: { code: 'UNAUTHENTICATED' } })).toBe(false); // only the control plane's own reason
    expect(
      isRevocation({ error: { code: 'UNAUTHENTICATED', details: { reason: 'CONNECTOR_CERTIFICATE_REJECTED' } } }),
    ).toBe(false);
    expect(isRevocation({})).toBe(false); // proxy, HTML, maintenance page
  });

  it('#10 the device agent keeps running when a proxy answers 401', async () => {
    const proxy: Server = createServer((_q, r) => {
      r.writeHead(401, { 'content-type': 'text/html' });
      r.end('<h1>401 Authorization Required</h1>');
    });
    await new Promise<void>((r) => proxy.listen(0, '127.0.0.1', r));
    const dir = mkdtempSync(join(tmpdir(), 'dnb-r10-'));
    dirs.push(dir);
    writeFileSync(
      join(dir, 'state.json'),
      JSON.stringify({
        url: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`,
        deviceId: 'dev_x',
        token: 'dnbdev_x',
        keyPem: '',
        enrolledAt: new Date().toISOString(),
      }),
    );
    const agent = new DeviceAgent({
      stateDir: dir,
      log: () => undefined,
      collect: async () => ({
        osType: 'linux',
        osVersion: '24.04',
        diskEncrypted: true,
        edrRunning: true,
        firewallEnabled: true,
        hostname: 'x',
        evidence: {},
      }),
    });
    try {
      await agent.run(60_000);
      expect(agent.wasRevoked).toBe(false);
      expect(agent.running).toBe(true);
    } finally {
      agent.stop();
      await new Promise((r) => proxy.close(r));
    }
  });
});

describe('small route fixes', () => {
  it("#16 an app owner cannot read another team's app through emergency mode or the overview", async () => {
    const carol = new Client(h.app);
    await carol.login('carol'); // owns the wiki, not Payroll
    expect((await carol.get('/api/apps/app_payroll/emergency')).status).toBe(404);
    expect((await carol.get('/api/apps/app_wiki/emergency')).status).toBe(200);
    await h.db.query(`UPDATE connectors SET status = 'offline'`);
    try {
      const mine = (await carol.get('/api/overview')).body.unhealthyApps as { id: string }[];
      const owned = (
        await h.db.query<{ id: string }>(`SELECT id FROM applications WHERE owner_user_id = 'usr_carol'`)
      ).map((r) => r.id);
      expect(mine.length).toBeGreaterThan(0);
      for (const a of mine) expect(owned).toContain(a.id);
      expect((await admin.get('/api/overview')).body.unhealthyApps.map((a: { id: string }) => a.id)).toContain(
        'app_payroll',
      );
    } finally {
      await h.db.query(`UPDATE connectors SET status = 'healthy'`);
    }
  });

  it('#16 creating emergency accounts at the same moment never passes the limit of two', async () => {
    await Promise.all(Array.from({ length: 5 }, () => admin.post('/api/emergency-access', {})));
    const n = await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND kind = 'break_glass' AND deleted_at IS NULL`,
      [tenant],
    );
    expect(n!.n).toBe(2);
  });
});

describe('quick review of step 3', () => {
  it('app owners see only their own apps in the emergency banner too', async () => {
    await h.db.query(
      `UPDATE applications SET emergency_eligible = true, emergency_until = now() + interval '1 hour', emergency_reason = 'IdP outage', emergency_started_at = now() WHERE id IN ('app_payroll', 'app_wiki')`,
    );
    try {
      const carol = new Client(h.app);
      await carol.login('carol');
      const ids = ((await carol.get('/api/emergency-access/status')).body.emergencyApps as { id: string }[]).map(
        (x) => x.id,
      );
      expect(ids).toContain('app_wiki');
      expect(ids).not.toContain('app_payroll');
      expect(
        ((await admin.get('/api/emergency-access/status')).body.emergencyApps as { id: string }[]).map((x) => x.id),
      ).toContain('app_payroll');
    } finally {
      await h.db.query(
        `UPDATE applications SET emergency_until = NULL, emergency_reason = NULL, emergency_started_at = NULL WHERE id IN ('app_payroll', 'app_wiki')`,
      );
    }
  });

  it("one unreadable secret does not hold back the organization's other secrets", async () => {
    const keys = h.app.deps.keys;
    const original = keys.decrypt.bind(keys);
    let calls = 0;
    (keys as unknown as { decrypt: typeof original }).decrypt = async (...a: Parameters<typeof original>) => {
      if (calls++ === 0) throw new Error('corrupted');
      return original(...a);
    };
    try {
      // Rotating moves every secret to the new key: the first one is unreadable, the others still move.
      // The new key is in place either way; the unreadable one is counted (the route audits and reports it).
      const r = await keys.rotateTenant(tenant);
      expect(r.unreadable).toBe(1);
      expect(r.reencrypted).toBeGreaterThan(0);
      expect(calls).toBeGreaterThan(1); // it went on after the first failure
    } finally {
      (keys as unknown as { decrypt: typeof original }).decrypt = original;
    }
  });
});
