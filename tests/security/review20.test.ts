/** Fixes of the review of 2026-12-23: app owners, headers of apps, copied connector credentials. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import WebSocket from 'ws';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { sha256 } from '../../apps/api/src/lib/crypto.ts';
import { NotWaitingError, TunnelHub } from '../../apps/api/src/services/tunnel.ts';
import { keepAlive } from '../../packages/shared/src/keepAlive.ts';
import { kickRevokedStreams } from '../../apps/api/src/services/jobs.ts';

let h: Harness;
let fc: FakeConnector;
let seen: Record<string, string> = {};
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app, (job) => {
    seen = (job as { headers?: Record<string, string> }).headers ?? {};
    return { ok: true, status: 200, headers: { 'content-type': 'text/plain' }, body: 'ok' };
  });
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
const as = async (w: string) => {
  const c = new Client(h.app);
  await c.login(w);
  return c;
};
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe('an application owner alone', () => {
  const make = async (carol: Client, alias: string, more: object = {}) =>
    (
      await carol.post('/api/apps', {
        name: alias,
        appType: 'web',
        internalHost: 'payroll.corp.internal',
        internalPort: 443,
        publicAlias: alias,
        sensitivity: 'medium',
        connectorGroupId: 'cg_hq',
        ...more,
      })
    ).body.id as string;
  it('cannot publish an app people can ask for, and approve them for an address nobody else has seen', async () => {
    const carol = await as('carol');
    const admin = await as('admin');
    const id = await make(carol, 'lunch', { requestsEnabled: true });
    const r = await carol.post(`/api/apps/${id}/publish`);
    expect([r.status, r.body.error?.details?.reason]).toEqual([403, 'ADMIN_REVIEW_REQUIRED']);
    // Published first and switched on afterwards is no way round either.
    expect((await carol.req('PATCH', `/api/apps/${id}`, { requestsEnabled: false })).status).toBe(200);
    expect((await carol.post(`/api/apps/${id}/publish`)).status).toBe(200);
    expect((await carol.req('PATCH', `/api/apps/${id}`, { requestsEnabled: true })).status).toBe(403);
    const other = await make(carol, 'lunch2', { requestsEnabled: true });
    expect((await admin.post(`/api/apps/${other}/publish`)).status).toBe(200);
  });
  it('cannot try out addresses of the network by publishing drafts', async () => {
    const carol = await as('carol');
    const id = await make(carol, 'probe');
    expect((await carol.post(`/api/apps/${id}/publish`)).status).toBe(200);
    expect((await carol.post(`/api/apps/${id}/test-connectivity`)).body.error?.details?.reason).toBe(
      'ADDRESS_NOT_APPROVED',
    );
    expect((await (await as('admin')).post(`/api/apps/${id}/test-connectivity`)).status).toBe(200);
  });
});

it('an app gets the CSRF header its own pages send (Rails, GitLab)', async () => {
  const c = await as('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  await c.openApp('app_grafana');
  await c.req('GET', '/', undefined, { host: 'grafana.apps.localhost:8080', 'x-csrf-token': 'the-apps-own' });
  expect(seen['x-csrf-token']).toBe('the-apps-own');
});

describe('a copied connector credential', () => {
  const CSR = async () => {
    const { newKeyAndCsr } = await import('../../apps/connector/src/connector.ts');
    return (await newKeyAndCsr('x')).csr;
  };
  const call = (url: string, secret: string, payload: object) =>
    h.app.inject({ method: 'POST', url, payload, headers: { authorization: `Bearer ${secret}` } });
  const enroll = async () => {
    const t = (await (await as('admin')).post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 })).body
      .token;
    return (
      await h.app.inject({
        method: 'POST',
        url: '/connector/v1/register',
        payload: { token: t, name: 'copied', csr: await CSR() },
      })
    ).json() as { connectorId: string; secret: string };
  };
  const renew = async (secret: string) => {
    const r = await call('/connector/v1/certificate', secret, { csr: await CSR() });
    return { status: r.statusCode, secret: r.json().secret as string };
  };
  const beat = async (secret: string) => {
    const r = await call('/connector/v1/heartbeat', secret, { version: '0.1.0' });
    return { status: r.statusCode, renew: r.json().renewCredential as boolean | undefined };
  };
  const events = async (id: string) =>
    (
      await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'connector.old_credential_used' AND target_id = $1`, [
        id,
      ])
    ).length;
  it('a lost answer can be made good, but once the new pair is in use the old one cannot renew, and people hear of it', async () => {
    const c = await enroll();
    const lost = await renew(c.secret);
    expect(lost.status).toBe(200);
    expect(await beat(c.secret)).toEqual({ status: 200, renew: true });
    const real = await renew(c.secret);
    expect(real.status).toBe(200);
    expect(await events(c.connectorId)).toBe(0);
    expect((await beat(real.secret)).status).toBe(200); // the real one uses its new pair
    expect(await beat(c.secret)).toEqual({ status: 200, renew: undefined }); // requests on their way still pass
    expect((await renew(c.secret)).status).toBe(401);
    expect(await events(c.connectorId)).toBe(1);
    expect((await beat(real.secret)).status).toBe(200);
  });
  it('a stream channel ends with the secret it was opened with, unless the connector shows the new one', async () => {
    const open = async (secret: string) => {
      const ws = new WebSocket(`ws://127.0.0.1:${(h.app.server.address() as AddressInfo).port}/connector/v1/stream`, {
        headers: { authorization: `Bearer ${secret}` },
      });
      const closed = new Promise<number>((r) => ws.on('close', (code) => r(code)));
      await new Promise((r) => ws.once('open', r));
      return { ws, closed };
    };
    const a = await enroll();
    const b = await enroll();
    const copy = await open(a.secret);
    const real = await open(b.secret);
    await expect
      .poll(() => h.app.deps.streams.local().map((x) => x.secretHash))
      .toEqual(expect.arrayContaining([sha256(a.secret), sha256(b.secret)]));
    const [na, nb] = [await renew(a.secret), await renew(b.secret)];
    await beat(na.secret);
    await beat(nb.secret);
    real.ws.send(JSON.stringify({ t: 'auth', secret: 'wrong' }));
    copy.ws.send(JSON.stringify({ t: 'auth', secret: nb.secret })); // neither helps
    await wait(100);
    real.ws.send(JSON.stringify({ t: 'auth', secret: nb.secret }));
    await expect.poll(() => h.app.deps.streams.local().map((x) => x.secretHash)).toContain(sha256(nb.secret));
    await kickRevokedStreams(h.app.deps);
    expect(copy.ws.readyState).toBe(WebSocket.OPEN); // the old secret is still good for a few minutes
    await h.db.query(`UPDATE connectors SET prev_valid_until = now() - interval '1 second' WHERE id = ANY($1)`, [
      [a.connectorId, b.connectorId],
    ]);
    expect(await kickRevokedStreams(h.app.deps)).toBe(1);
    expect(await copy.closed).not.toBe(4401);
    expect(real.ws.readyState).toBe(WebSocket.OPEN);
    real.ws.close();
  });
});

it('someone SCIM creates before their first day can be activated by SCIM', async () => {
  const token = (await (await as('admin')).post('/api/scim-tokens', { name: 'Okta' })).body.token as string;
  const auth = { authorization: `Bearer ${token}` };
  const made = await h.app.inject({
    method: 'POST',
    url: '/scim/v2/Users',
    headers: auth,
    payload: { userName: 'newhire@demo.dnb.local', active: false },
  });
  expect(made.json().active).toBe(false);
  const on = await h.app.inject({
    method: 'PATCH',
    url: `/scim/v2/Users/${made.json().id}`,
    headers: auth,
    payload: {
      schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
      Operations: [{ op: 'replace', path: 'active', value: true }],
    },
  });
  expect(on.json().active).toBe(true);
});

it('SCIM: an "active" nobody can read is refused, and `path: "name"` changes the name', async () => {
  const token = (await (await as('admin')).post('/api/scim-tokens', { name: 'Okta 2' })).body.token as string;
  const headers = { authorization: `Bearer ${token}` };
  const id = (
    await h.app.inject({
      method: 'POST',
      url: '/scim/v2/Users',
      headers,
      payload: { userName: 'names@demo.dnb.local' },
    })
  ).json().id as string;
  const patch = (...Operations: object[]) =>
    h.app.inject({
      method: 'PATCH',
      url: `/scim/v2/Users/${id}`,
      headers,
      payload: { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations },
    });
  for (const value of [[{ value: 'False' }], 0, 'no', {}])
    expect((await patch({ op: 'replace', path: 'active', value })).statusCode, JSON.stringify(value)).toBe(400);
  const r = await patch(
    { op: 'replace', path: 'name', value: { givenName: 'Ann', familyName: 'Lee' } },
    { op: 'replace', path: 'active', value: 'False' },
  );
  expect(r.statusCode, r.body).toBe(200);
  expect(r.json()).toMatchObject({ displayName: 'Ann Lee', active: false });
});

it('the Kubernetes manifest is valid for any group name', async () => {
  const { deployInstructions } = await import('../../apps/api/src/routes/connectors.ts');
  const names = (g: string) =>
    [
      ...deployInstructions('https://x.example', 't', g).kubernetes.matchAll(/name: (dnb-connector-\S+)|group: (\S+)/g),
    ].map((m) => m[1] ?? m[2]!);
  for (const g of ['2024', 'x'.repeat(80), `${'y'.repeat(79)}z`])
    for (const n of names(g)) {
      expect(n.replace(/["}]/g, '').length).toBeLessThanOrEqual(63);
    }
  expect(names('2024')).toContain('"2024"');
  expect(names('y'.repeat(80))[0]).not.toBe(names(`${'y'.repeat(79)}z`)[0]);
});

it('two replicas that start together on a new database agree on their shared secret, also after a new key version', async () => {
  const { createDb, migrate } = await import('../../apps/api/src/db/index.ts');
  const { Keyring, providerFromEnv } = await import('../../apps/api/src/services/keys.ts');
  const db = await createDb({});
  await migrate(db);
  const provider = providerFromEnv(Buffer.alloc(32, 7));
  const first = new Keyring(db, provider);
  // The second one asked before the first had written its key, and goes on after it.
  let asked = false;
  const late = new Proxy(db, {
    get: (t, k) =>
      k === 'one' && !asked
        ? async () => {
            asked = true;
            await first.systemSecret('x');
            return undefined;
          }
        : Reflect.get(t, k),
  });
  const second = new Keyring(late, provider);
  const [b, a] = [await second.systemSecret('x'), await first.systemSecret('x')];
  expect(b.equals(a)).toBe(true);
  expect(await db.query(`SELECT version, status FROM data_keys`)).toEqual([{ version: 1, status: 'active' }]);
  await (first as unknown as { create(s: string): Promise<string> }).create('_system');
  expect((await new Keyring(db, provider).systemSecret('x')).equals(a)).toBe(true);
  await db.close();
});

describe('several replicas: a job goes where a connector waits', () => {
  it('two jobs at once, and the next poll reaches the other replica', async () => {
    const [a, b] = [new TunnelHub(), new TunnelHub()];
    const job = { kind: 'probe' as const, appId: 'x', target: { host: 'h', port: 1, protocol: 'tcp' } };
    // As cluster.owners() does: the replica the connector polled last, never the asking one.
    let at = a;
    const to = (me: TunnelHub) => async (g: string, j: never, ms: number) =>
      at === me
        ? null
        : at.dispatch(g, j, ms, { localOnly: true }).catch((e) => {
            if (e instanceof NotWaitingError) return null;
            throw e;
          });
    a.forwarder = to(a) as never;
    b.forwarder = to(b) as never;
    let on = true;
    void (async () => {
      for (let i = 0; on; i++) {
        at = i % 2 ? b : a;
        const hub = at;
        for (const j of await hub.poll('con', 'g', 5000)) hub.respond('con', j.id, { ok: true });
      }
    })();
    await wait(20);
    const t0 = Date.now();
    expect(await Promise.all([1, 2, 3, 4].map(() => a.dispatch('g', job, 8000)))).toHaveLength(4);
    expect(Date.now() - t0).toBeLessThan(4000);
    on = false;
    a.close();
    b.close();
  }, 15_000);
  it('nobody waits anywhere: it ends in time, and leaves nothing queued', async () => {
    const a = new TunnelHub();
    a.forwarder = async () => null;
    const t0 = Date.now();
    await expect(
      a.dispatch('g', { kind: 'probe', appId: 'x', target: { host: 'h', port: 1, protocol: 'tcp' } }, 700),
    ).rejects.toThrow(/in time/);
    expect(Date.now() - t0).toBeLessThan(1500);
    expect(await a.poll('con', 'g', 10)).toEqual([]);
  });
});

it('a peer that stopped reading still shows that it is alive', async () => {
  let pings = 0;
  const on: Record<string, () => void> = {};
  const ws = {
    OPEN: 1,
    readyState: 1,
    isPaused: true,
    ping: () => {
      pings++;
    },
    terminate: () => {
      throw new Error('ended');
    },
    on: (e: string, f: () => void) => {
      on[e] = f;
    },
    once: () => undefined,
  };
  const stop = keepAlive(ws as never, 5);
  await wait(60);
  stop();
  expect(pings).toBeGreaterThan(4);
});

it('an app owner learns from an impact preview who gains access, not their risk or the state of their computers', async () => {
  await h.db.query(
    `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) SELECT 'risk_x', tenant_id, id, 'x', 'medium', 'x', 'test' FROM users WHERE id = 'usr_bob'`,
  );
  const carol = await as('carol');
  const app = (await h.db.one<{ id: string }>(
    `SELECT id FROM applications WHERE owner_user_id = 'usr_carol' AND status = 'published' ORDER BY id LIMIT 1`,
  ))!.id;
  for (const conditions of [{ maxRiskScore: 100 }, { device: 'healthy' }]) {
    const draft = {
      name: 'x',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: [app] },
      conditions,
    };
    const r = await carol.post('/api/policies/impact', { draft });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.text).not.toMatch(/risk score|encryption|endpoint|management/i);
    for (const x of r.body.changes) expect(x.reason).toBe('');
  }
});

it('saving one setting leaves what someone else changed meanwhile', async () => {
  const admin = await as('admin');
  const set = (b: object) => admin.patch('/api/settings', b);
  const get = async () => (await admin.get('/api/settings')).body.settings;
  await set({ enforceGuardrails: true, posture: { requireManaged: true } });
  expect((await set({ supportContact: 'desk' })).status).toBe(200);
  expect((await set({ posture: { requireEdr: true } })).status).toBe(200);
  expect(await get()).toMatchObject({
    enforceGuardrails: true,
    supportContact: 'desk',
    posture: { requireManaged: true, requireEdr: true },
  });
  // Nothing but the keys that were sent is written: a default never becomes a stored choice.
  await h.db.query(`UPDATE tenants SET settings = settings - 'recoveryCooloffHours'`);
  await set({ supportContact: 'desk 2' });
  expect(
    (await h.db.one<{ s: object }>(`SELECT settings AS s FROM tenants WHERE id LIKE 'tnt_demo%'`))!.s,
  ).not.toHaveProperty('recoveryCooloffHours');
  await set({ posture: { requireManaged: false, requireEdr: false } });
});

it('the verdicts of a deleted device-management integration go with it', async () => {
  const admin = await as('admin');
  const { createHmac } = await import('node:crypto');
  const state = async () =>
    (await admin.get('/api/devices/dev_alice_mbp')).body as {
      posture_status: string;
      mdm_compliant: boolean | null;
      vendor_edr_running: boolean | null;
      disk_encrypted: boolean;
    };
  await h.db.query(
    `UPDATE devices SET serial_number = 'SN-1', mdm_serial = 'SN-1', agent_disk_encrypted = true, agent_edr_running = true WHERE id = 'dev_alice_mbp'`,
  );
  const send = async (kind: string, ev: object) => {
    const i = (await admin.post('/api/integrations', { name: kind, kind })).body as { id: string; secret: string };
    const raw = JSON.stringify({ events: [ev] });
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
    expect(r.json().accepted, r.body).toBe(1);
    return i.id;
  };
  const mdm = await send('mdm', {
    type: 'device.compliance',
    device: { serialNumber: 'SN-1' },
    compliant: false,
    managed: true,
    diskEncrypted: false,
  });
  const edr = await send('edr', { type: 'edr.status', device: { serialNumber: 'SN-1' }, edrRunning: false });
  expect(await state()).toMatchObject({
    mdm_compliant: false,
    disk_encrypted: false,
    vendor_edr_running: false,
    posture_status: 'blocked',
  });
  expect((await admin.del(`/api/integrations/${mdm}`)).body).toMatchObject({ devices: 1, stillManaged: 1 });
  expect((await admin.del(`/api/integrations/${edr}`)).body).toMatchObject({ devices: 1, stillManaged: 0 });
  expect(await state()).toMatchObject({ mdm_compliant: null, disk_encrypted: true, vendor_edr_running: null });
  expect((await state()).posture_status).not.toBe('blocked');
});

it('a verified domain whose record is gone is shown as such', async () => {
  await h.db.query(
    `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by, missing_since) SELECT id, 'gone.example', 't', now(), 'usr_admin', '2026-12-20T00:00:00Z' FROM tenants WHERE id LIKE 'tnt_demo%'`,
  );
  const row = (await (await as('admin')).get('/api/settings/domains')).body.items.find(
    (x: { domain: string }) => x.domain === 'gone.example',
  );
  expect(row).toMatchObject({ verified: true, recordNeeded: true, unverifiedAt: '2026-12-27T00:00:00.000Z' });
});
