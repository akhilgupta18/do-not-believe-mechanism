/** Endpoint protection that DNB asks itself: CrowdStrike Falcon and Microsoft Defender. */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { edrSweep, suggest } from '../../apps/api/src/services/edr.ts';
import { crowdstrike, defender } from '../../apps/api/src/services/edrClients.ts';
import { createHmac } from 'node:crypto';
import { FakeEdr, FALCON, MSDEF } from '../helpers/fakeEdr.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness;
let ada: Client;
const edr = new FakeEdr();
const D = 'dev_alice_mbp';
type Row = Record<string, any>;
beforeAll(async () => {
  await edr.start();
  h = await createHarness({ allowPrivateIdpUrls: true });
  ada = new Client(h.app);
  await ada.login('admin');
  await h.db.query(
    `UPDATE devices SET hostname = 'alice-mbp.corp.example', serial_number = 'C02ALICE', last_checkin_at = now(), agent_edr_running = true WHERE id = $1`,
    [D],
  );
});
afterAll(async () => {
  edr.stop();
  await h?.close();
});
beforeEach(() => {
  edr.alerts = [];
  edr.hosts = [];
  edr.machines = [];
  edr.msAlerts = [];
  edr.broken = 0;
  edr.asked = [];
  edr.nextLinkOrigin = '';
});
const q = (sql: string, p: unknown[] = []) => h.db.query<Row>(sql, p as never);
const events = async (action: string) => (await ada.get(`/api/audit?action=${action}`)).body.items as Row[];
const signals = () =>
  q(
    `SELECT severity, status, resolved_by, device_id, user_id, description FROM risk_signals WHERE kind = 'edr_alert' ORDER BY created_at, id`,
  );
const due = () => q(`UPDATE signal_integrations SET next_sync_at = now(), hosts_at = NULL`);
const sweep = async () => {
  await due();
  return edrSweep(h.app.deps);
};
const dev = async () =>
  (
    await q(
      `SELECT edr_running, vendor_edr_running, posture_status, failed_checks, edr_host_id FROM devices WHERE id = $1`,
      [D],
    )
  )[0]!;
const connect = async (key: object = FALCON) => {
  const r = await ada.post('/api/integrations/connect', { name: 'Falcon', key });
  expect(r.status, r.text).toBe(201);
  return r.body.id as string;
};
const wipe = async () => {
  for (const i of (await ada.get('/api/integrations')).body.items) await ada.del(`/api/integrations/${i.id}`);
  await q(`DELETE FROM risk_signals WHERE kind = 'edr_alert'`);
};

describe('connecting', () => {
  it('tries the key first; one that is refused, or may not read, is not saved; the secret is never shown or logged', async () => {
    edr.host('h1');
    const bad = await ada.post('/api/integrations/connect', {
      name: 'Falcon',
      key: { ...FALCON, secret: 'w'.repeat(40) },
    });
    expect(bad.status).toBe(400);
    expect(bad.body.error.message).toMatch(/not saved.*refuses the key/);
    edr.broken = 200;
    expect((await ada.post('/api/integrations/connect', { name: 'Falcon', key: FALCON })).body.error.message).toMatch(
      /not in a form DNB can read/,
    );
    edr.broken = 0;
    for (const key of [
      { ...FALCON, region: 'mars' },
      { ...FALCON, clientId: 'x' },
      { ...MSDEF, region: 'common' },
      { ...FALCON, provider: 'other' },
    ])
      expect((await ada.post('/api/integrations/connect', { name: 'x', key })).status, JSON.stringify(key)).toBe(400);
    expect((await ada.get('/api/integrations')).body.items).toEqual([]);
    const id = await connect();
    const [shown] = (await ada.get('/api/integrations')).body.items;
    expect(shown).toMatchObject({
      id,
      provider: 'crowdstrike',
      region: 'eu-1',
      webhookUrl: null,
      hosts: 1,
      linked: 0,
      failures: 0,
    });
    expect(
      JSON.stringify([shown, await events('integration'), await q(`SELECT * FROM signal_integrations`)]),
    ).not.toContain(FALCON.secret);
    expect(
      (
        await h.app.inject({
          method: 'POST',
          url: `/hooks/v1/signals/${id}`,
          payload: '{}',
          headers: { 'content-type': 'application/json' },
        })
      ).statusCode,
      'has no webhook',
    ).toBe(401);
    await wipe();
  });
  it('only device administrators, with a recent sign-in', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    expect((await alice.post('/api/integrations/connect', { name: 'x', key: FALCON })).status).toBe(403);
    const old = new Client(h.app);
    await old.login('admin');
    await q(`UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_admin'`);
    await old.patch('/api/settings', { supportContact: 'x' });
    expect((await old.post('/api/integrations/connect', { name: 'x', key: FALCON })).body.error.code).toBe(
      'REAUTH_REQUIRED',
    );
    ada = new Client(h.app);
    await ada.login('admin');
  });
});

describe('which computer is which device', () => {
  it('is suggested by serial number, then name, only where it is unambiguous', () => {
    const v = (
      id: string,
      hostname: string | null,
      serial_number: string | null,
      mdm_serial: string | null = null,
    ) => ({ id, hostname, serial_number, mdm_serial });
    const c = (host_id: string, hostname: string | null, serial_number: string | null) => ({
      host_id,
      hostname,
      serial_number,
    });
    expect(
      suggest(
        [
          c('h1', 'x', 'C02'),
          c('h2', 'BOB.corp', null),
          c('h3', 'twin', null),
          c('h4', 'twin', null),
          c('h5', 'v5', 'To be filled by O.E.M.'),
        ],
        [
          v('d1', 'other', 'c02 '),
          v('d2', 'bob', null),
          v('d3', 'twin', null),
          v('d5', 'nope', 'To be filled by O.E.M.'),
        ],
      ),
    ).toEqual([
      { hostId: 'h1', deviceId: 'd1', by: 'serial number' },
      { hostId: 'h2', deviceId: 'd2', by: 'name' },
    ]);
    expect(
      suggest([c('h1', null, 'REAL')], [v('d1', null, 'CLAIMED', 'REAL'), v('d2', null, 'REAL')]),
      'claims the serial number an administrator gave another',
    ).toEqual([]);
  });
  it('counts only once an administrator confirmed it: before, an alert is about nobody', async () => {
    edr.host('h1', { hostname: 'ALICE-MBP', serial_number: 'c02alice', reduced_functionality_mode: 'yes' });
    edr.host('h2');
    edr.host('h3');
    edr.alert('a1', 'h1');
    const id = await connect();
    expect(await signals()).toEqual([
      expect.objectContaining({
        severity: 'high',
        status: 'open',
        device_id: null,
        user_id: null,
        description: 'Credential dumping (on ALICE-MBP, which was not linked to a device)',
      }),
    ]);
    expect((await dev()).vendor_edr_running).toBeNull();
    const page = (await ada.get(`/api/integrations/${id}/hosts`)).body;
    expect(page.hosts).toHaveLength(3);
    expect(page.suggestions).toEqual([{ hostId: 'h1', deviceId: D, by: 'serial number' }]);
    for (const links of [[{ deviceId: 'dev_none', hostId: 'h1' }], [{ deviceId: D, hostId: 'h9' }]])
      expect((await ada.post(`/api/integrations/${id}/links`, { links })).status).toBe(404);
    expect(
      (
        await ada.post(`/api/integrations/${id}/links`, {
          links: [
            { deviceId: D, hostId: 'h1' },
            { deviceId: D, hostId: 'h2' },
          ],
        })
      ).status,
    ).toBe(400);
    expect((await ada.post(`/api/integrations/${id}/links`, { links: [{ deviceId: D, hostId: 'h1' }] })).body).toEqual({
      ok: true,
      changed: 1,
    });
    expect((await signals())[0]).toMatchObject({ device_id: D, user_id: 'usr_alice' });
    expect(await dev()).toMatchObject({ vendor_edr_running: false, edr_running: false, posture_status: 'blocked' });
    const other = (await q(`SELECT id FROM devices WHERE id <> $1 LIMIT 1`, [D]))[0]!.id;
    expect(
      (await ada.post(`/api/integrations/${id}/links`, { links: [{ deviceId: other, hostId: 'h1' }] })).status,
      'one computer, one device',
    ).toBe(409);
    expect((await ada.post(`/api/integrations/${id}/links`, { links: [{ deviceId: D, hostId: null }] })).status).toBe(
      200,
    );
    expect(await dev()).toMatchObject({ vendor_edr_running: null, edr_running: true, edr_host_id: null });
    await wipe();
  });
});

describe('what it says', () => {
  let id = '';
  const link = async () => {
    edr.host('h1');
    id = await connect();
    expect((await ada.post(`/api/integrations/${id}/links`, { links: [{ deviceId: D, hostId: 'h1' }] })).status).toBe(
      200,
    );
  };
  const risk = async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    await alice.post(`/api/portal/devices/${D}/use-demo`);
    const { risk } = (await ada.get('/api/users/usr_alice')).body;
    expect(Array.isArray(risk)).toBe(true);
    return risk.length as number; // open ones only
  };
  beforeAll(async () => {
    await wipe();
  });
  beforeEach(async () => {
    await wipe();
    await link();
  });

  it('an alert is one signal however often it is read; worse there is worse here; closed there ends it here', async () => {
    edr.alert('a1', 'h1', { severity_name: 'Medium' });
    edr.alert('a2', 'h1', { severity_name: 'Informational' });
    await sweep();
    await sweep();
    expect((await signals()).map((x) => [x.severity, x.status, x.device_id])).toEqual([['medium', 'open', D]]);
    expect(await risk()).toBeGreaterThan(0);
    edr.alert('a1', 'h1', { severity_name: 'Critical', status: 'in_progress' });
    await sweep();
    expect((await signals())[0]).toMatchObject({ severity: 'critical', status: 'open' });
    edr.alert('a1', 'h1', { status: 'closed' });
    await sweep();
    expect((await signals())[0]).toMatchObject({ status: 'resolved', resolved_by: 'closed in CrowdStrike' });
    edr.alert('a3', 'h1', { status: 'closed' });
    await sweep();
    expect(await signals(), 'closed before DNB saw it').toHaveLength(1);
    edr.alert('a1', 'h1', { status: 'reopened' });
    await sweep();
    expect((await signals())[0]).toMatchObject({ status: 'open', resolved_by: null });
  });
  it('one an administrator resolved here stays resolved, although it is still open there', async () => {
    edr.alert('a1', 'h1');
    await sweep();
    const s = (await q(`SELECT id FROM risk_signals WHERE external_id = 'a1'`))[0]!;
    expect((await ada.post(`/api/risk-signals/${s.id}/resolve`, {})).status).toBe(200);
    edr.alert('a1', 'h1', { status: 'in_progress' });
    await sweep();
    expect((await signals())[0]!.status).toBe('resolved');
  });
  it('opened again there: open here once, also after an administrator resolved it; resolved here, it stays so until the next time', async () => {
    const at = (min: number) => ({ updated_timestamp: new Date(Date.now() + min * 60_000).toISOString() });
    const resolve = async () => {
      const s = (await q(`SELECT id FROM risk_signals WHERE external_id = 'a1'`))[0]!;
      expect((await ada.post(`/api/risk-signals/${s.id}/resolve`, {})).status).toBe(200);
    };
    const now = async () => (await signals())[0]!.status;
    edr.alert('a1', 'h1', at(-3));
    await sweep();
    edr.alert('a1', 'h1', { status: 'reopened', ...at(-2) });
    await sweep();
    await resolve();
    for (let i = 0; i < 3; i++) {
      await sweep();
      expect(await now(), `round ${i}`).toBe('resolved');
    }
    edr.alert('a1', 'h1', { status: 'closed', ...at(1) });
    await sweep();
    expect(await now()).toBe('resolved');
    edr.alert('a1', 'h1', { status: 'in_progress', ...at(2) });
    await sweep();
    expect(await now(), 'closed there, and open again').toBe('open');
  });
  it('a Defender alert goes the same way, through a real round', async () => {
    await wipe();
    edr.machines = [
      {
        id: 'm1',
        computerDnsName: 'alice-mbp',
        osPlatform: 'macOS',
        lastSeen: new Date().toISOString(),
        healthStatus: 'Active',
      },
    ];
    const ms = await connect(MSDEF);
    expect((await ada.post(`/api/integrations/${ms}/links`, { links: [{ deviceId: D, hostId: 'm1' }] })).status).toBe(
      200,
    );
    let min = -9;
    const put = async (status: string) => {
      edr.msAlerts = [
        {
          id: 'd1',
          machineId: 'm1',
          computerDnsName: 'alice-mbp',
          severity: 'High',
          title: 'Bad thing',
          status,
          lastUpdateTime: new Date(Date.now() + ++min * 60_000).toISOString(),
        },
      ];
      await sweep();
      return (await signals()).map((x) => [x.status, x.user_id]);
    };
    expect(await put('New')).toEqual([['open', 'usr_alice']]);
    expect(await put('Resolved')).toEqual([['resolved', 'usr_alice']]);
    expect(await put('InProgress')).toEqual([['open', 'usr_alice']]);
  });
  it('taken off a computer, or the connection deleted: what it said ends too; removing the device is no way out', async () => {
    const contain = async () => {
      edr.host('h1', { status: 'contained' });
      edr.alert('a1', 'h1');
      await sweep();
      expect((await signals()).filter((x) => x.status === 'open' && x.user_id === 'usr_alice')).toHaveLength(2);
    };
    await contain();
    edr.host('h2');
    await sweep();
    const late = new Client(h.app);
    await late.login('admin');
    await q(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' ORDER BY created_at DESC LIMIT 1)`,
    );
    const links = (hostId: string | null, c = ada) =>
      c.post(`/api/integrations/${id}/links`, { links: [{ deviceId: D, hostId }] });
    for (const to of [null, 'h2']) expect((await links(to, late)).body.error.code, String(to)).toBe('REAUTH_REQUIRED');
    expect((await links('h2')).status).toBe(200);
    expect((await signals()).filter((x) => x.user_id === 'usr_alice' && x.status === 'open')).toEqual([]);
    expect((await links('h1')).status).toBe(200);
    expect((await signals()).filter((x) => x.user_id === 'usr_alice' && x.status === 'open')).toHaveLength(2);
    await q(`UPDATE devices SET deleted_at = now() WHERE id = $1`, [D]);
    try {
      await sweep();
      expect(
        (await signals()).filter((x) => x.severity === 'critical' && x.status === 'open'),
        'still cut off',
      ).toHaveLength(1);
      edr.host('h1', { status: 'normal' });
      await sweep();
      expect((await signals()).filter((x) => x.severity === 'critical' && x.status === 'open')).toEqual([]);
    } finally {
      await q(`UPDATE devices SET deleted_at = NULL WHERE id = $1`, [D]);
    }
    await contain();
    expect((await ada.del(`/api/integrations/${id}`)).status).toBe(200);
    expect((await signals()).filter((x) => x.status === 'open')).toEqual([]);
  });
  it('the list of computers fails: the alerts are read all the same, and the failure is said', async () => {
    edr.hosts = [];
    edr.alert('a1', 'h1');
    expect(await sweep()).toBe(0);
    expect(await signals()).toMatchObject([{ status: 'open', user_id: 'usr_alice' }]);
    expect((await q(`SELECT last_error, failures FROM signal_integrations WHERE id = $1`, [id]))[0]).toMatchObject({
      failures: 1,
      last_error: expect.stringMatching(/no computers at all/),
    });
  });
  it('a script that reports the same device neither breaks the link nor overrules the service', async () => {
    const hook = (await ada.post('/api/integrations', { name: 'Script', kind: 'edr' })).body as {
      id: string;
      secret: string;
      webhookUrl: string;
    };
    await q(`UPDATE devices SET mdm_serial = 'SN-HOOK' WHERE id = $1`, [D]);
    edr.host('h1', { reduced_functionality_mode: 'yes' });
    await sweep();
    expect((await dev()).edr_running).toBe(false);
    const send = async (serialNumber: string, type = 'edr.status') => {
      const body = JSON.stringify({
        events: [
          type === 'edr.status'
            ? { type, device: { serialNumber }, edrRunning: true }
            : { type, device: { serialNumber }, severity: 'critical', title: 'x' },
        ],
      });
      const ts = String(Math.floor(Date.now() / 1000));
      return h.app.inject({
        method: 'POST',
        url: new URL(hook.webhookUrl).pathname,
        headers: {
          'content-type': 'application/json',
          'x-dnb-timestamp': ts,
          'x-dnb-signature': `v1=${createHmac('sha256', hook.secret).update(`${ts}.${body}`).digest('hex')}`,
        },
        payload: body,
      });
    };
    const r = await send('SN-HOOK');
    expect(r.json()).toMatchObject({ accepted: 0, results: [{ status: 'ignored', deviceId: D }] });
    expect((await q(`SELECT edr_integration_id FROM devices WHERE id = $1`, [D]))[0]!.edr_integration_id).toBe(id);
    await sweep();
    expect((await dev()).edr_running).toBe(false);
    expect((await send('SN-NOBODY', 'edr.alert')).json()).toMatchObject({
      accepted: 0,
      results: [{ status: 'unmatched' }],
    });
    expect((await events('integration.unmatched'))[0]!.reason).toMatch(/1 event\(s\)/);
    await q(`UPDATE devices SET mdm_serial = NULL WHERE id = $1`, [D]);
  });
  it("a computer without a working sensor fails the check, whatever its agent says; one that is fine doesn't outvote the agent", async () => {
    const before = (await events('device.edr_status')).length;
    expect(await dev()).toMatchObject({ edr_running: true, vendor_edr_running: true });
    edr.host('h1', { reduced_functionality_mode: 'yes' });
    await sweep();
    expect(await dev()).toMatchObject({ edr_running: false, posture_status: 'blocked' });
    edr.host('h1');
    await sweep();
    expect((await dev()).edr_running).toBe(true);
    edr.host('h1', { last_seen: new Date(Date.now() - 3 * 86_400_000).toISOString() });
    await sweep();
    expect((await dev()).edr_running, 'used here, silent there').toBe(false);
    edr.host('h1');
    await sweep();
    edr.hosts = [];
    edr.host('h2');
    await sweep();
    expect((await dev()).edr_running, 'gone there').toBe(false);
    edr.host('h1');
    await q(`UPDATE devices SET agent_edr_running = false WHERE id = $1`, [D]);
    await sweep();
    expect(await dev()).toMatchObject({ vendor_edr_running: true, edr_running: false });
    await q(`UPDATE devices SET agent_edr_running = true WHERE id = $1`, [D]);
    expect((await events('device.edr_status')).length - before).toBeLessThan(12);
  });
  it('a computer that was cut off from the network is a critical signal until that is lifted', async () => {
    edr.host('h1', { status: 'containment_pending' });
    await sweep();
    edr.host('h1', { status: 'contained' });
    await sweep();
    expect(await signals()).toEqual([
      expect.objectContaining({
        severity: 'critical',
        status: 'open',
        device_id: D,
        description: 'CrowdStrike has cut this computer off from the network.',
      }),
    ]);
    edr.host('h1', { status: 'normal' });
    await sweep();
    expect((await signals())[0]).toMatchObject({ status: 'resolved', resolved_by: 'lifted in CrowdStrike' });
    edr.host('h1', { status: 'contained' });
    await sweep();
    expect((await signals()).map((x) => x.status)).toEqual(['open']);
  });
  it("can't be reached: what it said stays, it is asked less often, and the administrators hear of it once, and when it is over", async () => {
    edr.host('h1', { reduced_functionality_mode: 'yes' });
    await sweep();
    edr.broken = 503;
    for (let i = 0; i < 6; i++) expect(await sweep()).toBe(0);
    expect((await dev()).edr_running).toBe(false);
    const [i] = (await ada.get('/api/integrations')).body.items;
    expect(i).toMatchObject({ failures: 6, last_error: 'The service answered HTTP 503.' });
    expect(
      (
        await q(`SELECT next_sync_at > now() + interval '14 minutes' AS later FROM signal_integrations WHERE id = $1`, [
          id,
        ])
      )[0],
    ).toEqual({ later: true });
    expect(await events('integration.sync_failing')).toHaveLength(1);
    expect((await ada.post(`/api/integrations/${id}/sync`)).status).toBe(502);
    edr.broken = 0;
    expect(await sweep()).toBe(1);
    expect(await events('integration.sync_recovered')).toHaveLength(1);
    edr.hosts = [];
    expect(await sweep(), 'suddenly no computers at all').toBe(0);
    expect((await dev()).edr_running).toBe(false);
  });
  it('a new key is tried first, and only for the same service; deleting the connection takes back what it said', async () => {
    edr.host('h1', { reduced_functionality_mode: 'yes' });
    await sweep();
    const put = (key: object) => ada.req('PUT', `/api/integrations/${id}/key`, key);
    expect((await put({ ...FALCON, secret: 'w'.repeat(40) })).status).toBe(400);
    expect((await put(MSDEF)).status).toBe(400);
    edr.secret = 'n'.repeat(40);
    try {
      expect(await sweep()).toBe(0);
      expect((await put({ ...FALCON, secret: 'n'.repeat(40) })).status).toBe(200);
      expect(await sweep()).toBe(1);
    } finally {
      edr.secret = FALCON.secret;
    }
    expect((await ada.del(`/api/integrations/${id}`)).status).toBe(200);
    expect(await dev()).toMatchObject({ edr_running: true, edr_host_id: null });
  });
});

describe('the two services', () => {
  it('CrowdStrike: every page, only what is asked for, and names cleaned', async () => {
    for (let i = 0; i < 5; i++) edr.host(`h${i}`, { hostname: `pc\u0007${i}` });
    const c = crowdstrike({ region: 'eu-1', clientId: 'c', secret: FALCON.secret }, true);
    const all = await c.hosts();
    expect(all.map((x) => x.hostname)).toEqual(['pc 0', 'pc 1', 'pc 2', 'pc 3', 'pc 4']);
    expect(edr.asked.filter((x) => x.url.startsWith('/devices')).length).toBe(3);
    expect(edr.asked.filter((x) => x.url.includes('token'))).toHaveLength(1);
    edr.alerts = [{ composite_id: 'x' }, { ...edr.alert('ok', 'h1'), device: undefined }];
    expect(await c.alerts(new Date(Date.now() - 60_000))).toEqual([
      expect.objectContaining({ id: 'ok', hostId: 'h1', severity: 'high', open: true }),
    ]);
  });
  it('Defender: machines and alerts; the token never goes to another address', async () => {
    const m = (id: string, healthStatus: string) => ({
      id,
      computerDnsName: `${id}.corp`,
      osPlatform: 'Windows11',
      lastSeen: '2026-12-01T00:00:00Z',
      healthStatus,
    });
    edr.machines = [
      m('m1', 'Active'),
      m('m2', 'Inactive'),
      m('m3', 'ImpairedCommunication'),
      m('m4', 'NoSensorData'),
      m('m5', 'Unknown'),
    ];
    edr.msAlerts = [
      {
        id: 'd1',
        machineId: 'm1',
        title: 'Meterpreter',
        severity: 'High',
        status: 'New',
        lastUpdateTime: new Date().toISOString(),
      },
      {
        id: 'd2',
        machineId: 'm1',
        title: 'x',
        severity: 'UnSpecified',
        status: 'Resolved',
        lastUpdateTime: new Date().toISOString(),
      },
    ];
    const c = defender({ ...MSDEF }, true);
    expect((await c.hosts()).map((x) => [x.id, x.state])).toEqual([
      ['m1', 'running'],
      ['m2', 'off'],
      ['m3', 'running'],
      ['m4', 'off'],
      ['m5', 'running'],
    ]);
    expect((await c.alerts(new Date(Date.now() - 60_000))).map((a) => [a.id, a.severity, a.open])).toEqual([
      ['d1', 'high', true],
      ['d2', null, false],
    ]);
    expect(edr.asked.find((x) => x.url.includes('token'))!.body).toContain(
      'scope=https%3A%2F%2Fapi.securitycenter.microsoft.com%2F.default',
    );
    edr.nextLinkOrigin = 'http://evil.example';
    await expect(c.hosts()).rejects.toThrow(/another address/);
    edr.machines = [];
    expect(await c.hosts()).toEqual([]);
  });
});

describe('against a taken-over computer', () => {
  beforeAll(async () => {
    await wipe();
  });
  const pack = async () =>
    ((await ada.get('/api/security/packs')).body.items as Row[]).find((p) => p.id === 'taken-over-computer')!;
  const app = async () =>
    (await q(`SELECT confirm_sessions AS each FROM applications WHERE id = 'app_grafana'`))[0]!.each;
  it('the pack turns on the passkey each time and stricter limits; the second administrator only where there are two', async () => {
    await q(`UPDATE applications SET sensitivity = 'high' WHERE id = 'app_grafana'`);
    const before = await pack();
    expect(before.applied).toBe(false);
    expect(before.changes.map((c: Row) => c.setting).join('; ')).toMatch(
      /Passkey each time: .*High apps|High apps.*Passkey each time/,
    );
    expect(before.changes.map((c: Row) => c.setting)).not.toContain('A second administrator approves risky changes');
    expect(before.warnings.join(' ')).toMatch(/needs two super admins/);
    expect(before.warnings.join(' ')).toMatch(/no passkey yet/);
    const alice = new Client(h.app);
    await alice.login('alice');
    expect((await alice.post('/api/security/packs/taken-over-computer/apply')).status).toBe(403);
    expect(await app()).toBe(false);
    expect((await ada.post('/api/security/packs/taken-over-computer/apply')).status).toBe(200);
    expect(await app()).toBe(true);
    expect((await ada.get('/api/settings')).body.settings).toMatchObject({
      fourEyes: false,
      recoveryCooloffHours: 48,
      guardrails: { high: { minAuthStrength: 'phishing_resistant', maxRiskScore: 40 } },
    });
    // All that can be done is done, but its second administrator is missing: not "in place".
    expect(await pack()).toMatchObject({ applied: false, changes: [] });
    await q(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, id, 'super_admin', 'test' FROM users WHERE id = 'usr_alice'`,
    );
    expect((await pack()).changes).toEqual([
      { setting: 'A second administrator approves risky changes', from: 'off', to: 'on' },
    ]);
    expect((await ada.post('/api/security/packs/taken-over-computer/apply')).status).toBe(200);
    expect((await ada.get('/api/settings')).body.settings.fourEyes).toBe(true);
    expect((await pack()).applied).toBe(true);
    await q(`UPDATE tenants SET settings = settings - 'fourEyes', updated_at = now()`);
    await q(`DELETE FROM role_assignments WHERE user_id = 'usr_alice' AND role_key = 'super_admin'`);
  });
  it('an alert of the endpoint protection closes a sensitive app that is open, and opens it again when it is over', async () => {
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    expect(
      (
        await ada.post('/api/policies', {
          name: 'Alice',
          effect: 'allow',
          subjects: { users: ['usr_alice'] },
          targets: { applications: ['app_grafana'] },
        })
      ).status,
    ).toBe(201);
    edr.host('h1');
    const id = await connect();
    await ada.post(`/api/integrations/${id}/links`, { links: [{ deviceId: D, hostId: 'h1' }] });
    const evaluateNow = async () =>
      (
        await ada.post('/api/policies/simulate', {
          userId: 'usr_alice',
          appId: 'app_grafana',
          deviceId: D,
          authStrength: 'phishing_resistant',
        })
      ).body as Row;
    const calm = await evaluateNow();
    expect(calm, JSON.stringify(calm)).toMatchObject({ granted: true });
    edr.alert('x1', 'h1', { severity_name: 'High' });
    await sweep();
    const alarmed = await evaluateNow();
    expect(alarmed.riskScore).toBeGreaterThan(40);
    expect(alarmed.granted).toBe(false);
    expect(JSON.stringify(alarmed.decision.reasons)).toMatch(/Unusual activity was detected/);
    edr.alert('x1', 'h1', { status: 'closed' });
    await sweep();
    expect(await evaluateNow()).toMatchObject({ granted: true, riskScore: calm.riskScore });
    await wipe();
  });
  it('the security score names what is missing', async () => {
    const check = async (key: string) =>
      ((await ada.get('/api/security/score')).body.checks as Row[]).find((c) => c.key === key)!;
    await wipe();
    expect((await check('edr')).status).not.toBe('pass');
    expect((await check('second_admin')).nextStep).toMatch(/two super admins/);
    edr.host('h1');
    await connect();
    expect((await check('edr')).status).toBe('pass');
    await wipe();
    await ada.post('/api/policies', {
      name: 'Open to all',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: ['app_grafana'] },
    });
    expect((await check('narrow_access')).detail).toMatch(/Everyone may open/);
  });
});
describe('very many alerts at once', () => {
  const fill = (n: number, time: (i: number) => number) => {
    for (let i = 0; i < n; i++)
      edr.alerts.push({
        composite_id: `m${i}`,
        severity_name: 'Low',
        status: 'closed',
        updated_timestamp: new Date(time(i)).toISOString(),
        device: { device_id: 'h1' },
      });
  };
  it('more than the service lists for one question: read on from the newest; all at one moment: said, not passed over in silence', async () => {
    const t0 = Date.now() - 3_600_000;
    fill(10_400, (i) => t0 + i * 10);
    edr.alerts.push({
      composite_id: 'last',
      severity_name: 'Critical',
      status: 'new',
      updated_timestamp: new Date(t0 + 200_000).toISOString(),
      device: { device_id: 'h1' },
    });
    const client = crowdstrike(FALCON, true);
    expect((await client.alerts(new Date(t0 - 1000))).some((a) => a.id === 'last')).toBe(true);
    edr.alerts = [];
    fill(10_001, () => t0);
    await expect(client.alerts(new Date(t0))).rejects.toThrow(/at the same moment/);
  }, 60_000);
});

it('an alert that is opened again belongs to the computer it is linked to now', async () => {
  await wipe();
  edr.host('h1');
  const id = await connect();
  const link = async (deviceId: string, hostId: string | null) =>
    expect((await ada.post(`/api/integrations/${id}/links`, { links: [{ deviceId, hostId }] })).status).toBe(200);
  await link(D, 'h1');
  edr.alert('b1', 'h1');
  await sweep();
  expect((await signals())[0]).toMatchObject({ status: 'open', device_id: D, user_id: 'usr_alice' });
  edr.alert('b1', 'h1', { status: 'closed' });
  await sweep();
  // Linked to Bob's computer while it was closed.
  await link(D, null);
  await link('dev_bob_win', 'h1');
  edr.alert('b1', 'h1', { status: 'reopened' });
  await sweep();
  expect((await signals())[0]).toMatchObject({ status: 'open', device_id: 'dev_bob_win', user_id: 'usr_bob' });
});
