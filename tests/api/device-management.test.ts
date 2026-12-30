/** Device management that DNB asks itself: Microsoft Intune and Jamf Pro. */
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { createHmac } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConnection, syncConnection } from '../../apps/api/src/services/edr.ts';
import { edrClient } from '../../apps/api/src/services/edrClients.ts';
import { jamfServer } from '../../apps/api/src/services/mdmClients.ts';
import { FakeMdm, JAMFPRO, MSINTUNE } from '../helpers/fakeMdm.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
const ALICE = 'dev_alice_mbp';
const mdm = new FakeMdm();
let h: Harness;
let admin: Client;
let intune = '';
let jamf = '';
const device = (id = ALICE) =>
  h.db.one<any>(
    `SELECT managed, mdm_compliant, vendor_disk_encrypted, disk_encrypted, mdm_source, mdm_host_id, mdm_integration_id, posture_status, os_version FROM devices WHERE id = $1`,
    [id],
  ) as Promise<Record<string, any>>;
const again = async (id: string) =>
  syncConnection(h.app.deps, { ...(await loadConnection(h.db, T, id))!, hosts_at: null });
const link = (id: string, links: object[], c = admin) => c.post(`/api/integrations/${id}/links`, { links });
beforeAll(async () => {
  await mdm.start();
  h = await createHarness({ allowPrivateIdpUrls: true });
  admin = new Client(h.app);
  await admin.login('admin');
  mdm.device('w1', { serialNumber: 'WIN-1' });
  mdm.device('w2', { complianceState: 'noncompliant' });
  mdm.device('w3', { deviceName: 'PC3' });
  mdm.mac('1');
});
afterAll(async () => {
  await h?.close();
  mdm.stop();
});

describe('what the services say, in one form', () => {
  const one = async (k: typeof MSINTUNE) => {
    const m = new Map((await edrClient(k.provider, k, true).hosts()).map((x) => [x.id, x]));
    return (id: string) => m.get(id)!;
  };
  it("Intune: every page; states it can't judge say nothing; one that is being wiped is no longer managed", async () => {
    const keep = mdm.devices;
    mdm.device('grace', { complianceState: 'inGracePeriod' });
    mdm.device('odd', { complianceState: 'configManager', isEncrypted: null, osVersion: 'unknown', serialNumber: '' });
    mdm.device('wipe', { managementState: 'wipePending' });
    mdm.device('failed', { managementState: 'retireFailed' });
    const x = await one(MSINTUNE);
    mdm.devices = keep;
    expect(x('w1')).toMatchObject({
      hostname: 'w1',
      serialNumber: 'WIN-1',
      managed: true,
      compliant: true,
      encrypted: true,
      osVersion: '10.0.22631.3155',
    });
    expect(x('w2').compliant).toBe(false);
    expect(x('grace').compliant).toBe(true);
    expect(x('odd')).toMatchObject({
      compliant: null,
      encrypted: null,
      osVersion: null,
      serialNumber: null,
      managed: true,
    });
    expect([x('wipe').managed, x('failed').managed]).toEqual([false, true]);
  });
  it("Jamf: FileVault from the start volume, else from the summary; a computer without remote management isn't managed", async () => {
    const keep = mdm.macs;
    mdm.mac('2', { diskEncryption: { bootPartitionEncryptionDetails: { partitionFileVault2State: 'DECRYPTING' } } });
    mdm.mac('3', {
      diskEncryption: null,
      operatingSystem: { version: '14.1 (23B74)', fileVault2Status: 'NOT_ENCRYPTED' },
    });
    mdm.mac('4', {
      diskEncryption: {},
      operatingSystem: {},
      general: { name: 'x', remoteManagement: { managed: false } },
    });
    for (let i = 10; i < 230; i++) mdm.mac(String(i));
    const x = await one(JAMFPRO);
    mdm.macs = keep;
    expect(x('1')).toMatchObject({
      serialNumber: 'C021',
      managed: true,
      compliant: null,
      encrypted: true,
      osVersion: '26.2',
    });
    expect(x('2').encrypted).toBe(false);
    expect(x('3')).toMatchObject({ encrypted: false, osVersion: '14.1' });
    expect(x('4')).toMatchObject({ encrypted: null, managed: false, osVersion: null });
    expect(x('229')).toBeDefined();
  });
  it('the next page only at the same service: the token goes with it', async () => {
    mdm.nextLinkOrigin = 'http://127.0.0.1:1';
    try {
      await expect(edrClient('intune', MSINTUNE, true).hosts()).rejects.toThrow(/another address/);
    } finally {
      mdm.nextLinkOrigin = '';
    }
  });
  it.each([
    ['acme.jamfcloud.com', 'acme.jamfcloud.com'],
    ['https://Jamf.Corp.test:8443/', 'jamf.corp.test:8443'],
    ['http://acme.test', null],
    ['acme.test/path', null],
    ['localhost', null],
    ['10.0.0.5', null],
    ['a@b.test', null],
    ['', null],
  ])('the server of Jamf: %s', (v, want) => {
    expect(jamfServer(v)).toBe(want);
  });
  it("an internal address is refused where the operator hasn't allowed it", async () => {
    await expect(edrClient('jamf', JAMFPRO, false).hosts()).rejects.toThrow();
  });
});

describe('connecting', () => {
  it('a wrong key or server is said and not saved; only who may, with a fresh sign-in', async () => {
    const bad = await admin.post('/api/integrations/connect', {
      name: 'X',
      key: { ...MSINTUNE, secret: 'z'.repeat(40) },
    });
    expect(bad.status).toBe(400);
    expect(bad.body.error.message).toMatch(/not saved.*refuses the key/);
    for (const key of [
      { ...JAMFPRO, region: '10.1.1.1' },
      { ...MSINTUNE, region: 'corp.test' },
      { ...JAMFPRO, clientId: 'x y' },
    ])
      expect((await admin.post('/api/integrations/connect', { name: 'X', key })).status).toBe(400);
    const bob = new Client(h.app);
    await bob.login('bob');
    expect((await bob.post('/api/integrations/connect', { name: 'X', key: MSINTUNE })).status).toBe(403);
    expect((await admin.get('/api/integrations')).body.items).toEqual([]);
  });
  it('lists the computers, suggests, and nothing counts before somebody confirms', async () => {
    const r = await admin.post('/api/integrations/connect', { name: 'Intune', key: MSINTUNE });
    expect(r.status, r.text).toBe(201);
    expect(r.body.computers).toBe(3);
    intune = r.body.id;
    const j = await admin.post('/api/integrations/connect', { name: 'Jamf', key: JAMFPRO });
    expect(j.status, j.text).toBe(201);
    jamf = j.body.id;
    expect(await h.db.one(`SELECT kind, provider, region FROM signal_integrations WHERE id = $1`, [jamf])).toEqual({
      kind: 'mdm',
      provider: 'jamf',
      region: 'acme.jamfcloud.com',
    });
    expect((await admin.get('/api/integrations')).text).not.toContain('mmmm');
    await h.db.query(
      `UPDATE devices SET serial_number = 'WIN-1', managed = false, mdm_compliant = NULL, mdm_integration_id = NULL WHERE id = $1`,
      [ALICE],
    );
    await again(intune);
    const v = (await admin.get(`/api/integrations/${intune}/hosts`)).body;
    expect(v.suggestions).toEqual([{ hostId: 'w1', deviceId: ALICE, by: 'serial number' }]);
    expect(v.hosts.find((x: any) => x.host_id === 'w2')).toMatchObject({ compliant: false, managed: true });
    expect((await device()).managed).toBe(false);
  });
});

describe('a linked computer', () => {
  it('is managed as long as it is there, and only then', async () => {
    expect((await link(intune, [{ deviceId: ALICE, hostId: 'w1' }])).body).toEqual({ ok: true, changed: 1 });
    expect(await device()).toMatchObject({
      managed: true,
      mdm_compliant: true,
      mdm_host_id: 'w1',
      mdm_source: 'Intune',
      posture_status: 'healthy',
    });
    expect((await admin.get('/api/integrations')).body.items.find((x: any) => x.id === intune)).toMatchObject({
      linked: 1,
      hosts: 3,
    });
    mdm.device('w1', { serialNumber: 'WIN-1', complianceState: 'noncompliant' });
    await again(intune);
    expect(await device()).toMatchObject({ managed: true, mdm_compliant: false, posture_status: 'blocked' });
    mdm.device('w1', { serialNumber: 'WIN-1', isEncrypted: false });
    await again(intune);
    expect(await device()).toMatchObject({ mdm_compliant: true, disk_encrypted: false, posture_status: 'blocked' });
    mdm.device('w1', { serialNumber: 'WIN-1' });
    await again(intune);
    expect((await device()).posture_status).toBe('healthy');
    mdm.devices = mdm.devices.filter((d) => d.id !== 'w1');
    await again(intune);
    expect(await device()).toMatchObject({ managed: false, mdm_compliant: null, posture_status: 'blocked' });
    expect(
      (
        await h.db.one<any>(
          `SELECT reason FROM audit_events WHERE action = 'device.mdm_attested' ORDER BY seq DESC LIMIT 1`,
        )
      ).reason,
    ).toMatch(/Intune no longer lists/);
    mdm.device('w1', { serialNumber: 'WIN-1' });
    await again(intune);
    expect((await device()).managed).toBe(true);
  });
  it('the same answer again writes nothing', async () => {
    const n = async () =>
      (await h.db.one<any>(`SELECT count(*)::int AS n FROM audit_events WHERE action = 'device.mdm_attested'`)).n;
    const before = await n();
    await again(intune);
    await again(intune);
    expect(await n()).toBe(before);
  });
  it('the service is down, or suddenly lists nothing: what it said stays, and is said', async () => {
    mdm.broken = 503;
    await expect(again(intune)).rejects.toThrow(/503/);
    mdm.broken = 0;
    const keep = mdm.devices;
    mdm.devices = [];
    await expect(again(intune)).rejects.toThrow(/no computers at all/);
    mdm.devices = keep;
    expect((await device()).managed).toBe(true);
    await again(intune);
  });
  it('nobody overrules it by hand or through a webhook; one device, one computer', async () => {
    const r = await admin.patch(`/api/devices/${ALICE}`, { managed: false });
    expect(r.status).toBe(409);
    expect(r.body.error.message).toMatch(/device management says/);
    expect((await admin.patch(`/api/devices/${ALICE}`, { ownership: 'corporate' })).status).toBe(200);
    expect((await link(jamf, [{ deviceId: ALICE, hostId: '1' }])).status).toBe(409);
    const taken = await link(intune, [{ deviceId: 'dev_bob_win', hostId: 'w1' }]);
    expect(taken.status, taken.text).toBe(409);
    expect(taken.body.error.message).toMatch(/linked to another device already/);
    const hook = (await admin.post('/api/integrations', { name: 'Script', kind: 'mdm' })).body;
    const body = JSON.stringify({
      events: [{ type: 'device.compliance', device: { id: ALICE }, managed: false, compliant: false }],
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const sent = await h.app.inject({
      method: 'POST',
      url: new URL(hook.webhookUrl).pathname,
      headers: {
        'content-type': 'application/json',
        'x-dnb-timestamp': ts,
        'x-dnb-signature': `v1=${createHmac('sha256', hook.secret).update(`${ts}.${body}`).digest('hex')}`,
      },
      payload: body,
    });
    expect(sent.json().results[0]).toMatchObject({ status: 'ignored' });
    expect((await device()).managed).toBe(true);
  });
  it('linking gives "managed", so it takes a fresh sign-in, and never an emergency session', async () => {
    const old = new Client(h.app);
    await old.login('admin');
    await h.db
      .query(
        `UPDATE user_sessions SET created_at = now() - interval '2 hours', last_strong_auth_at = now() - interval '2 hours' WHERE id = (SELECT id FROM user_sessions ORDER BY created_at DESC LIMIT 1)`,
      )
      .catch(() =>
        h.db.query(
          `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE id = (SELECT id FROM user_sessions ORDER BY created_at DESC LIMIT 1)`,
        ),
      );
    const { authCache } = await import('../../apps/api/src/services/authCache.ts');
    authCache(h.db).clear();
    const r = await link(intune, [{ deviceId: ALICE, hostId: null }], old);
    expect(r.status, r.text).toBe(403);
    expect(r.body.error.code).toBe('REAUTH_REQUIRED');
    // An emergency session, however fresh.
    const e = (await admin.post('/api/emergency-access', { label: 'e' })).body;
    const em = new Client(h.app);
    await em.get('/api/auth/session');
    const { organization, account, password } = e;
    const s = await em.post('/api/auth/emergency', { organization, account, password, code: totp(e.totpSecret) });
    expect(s.status, s.text).toBe(200);
    const no = await link(intune, [{ deviceId: ALICE, hostId: null }], em);
    expect(no.status, no.text).toBe(403);
    expect(no.body.error.message).toMatch(/[Ee]mergency session/);
    expect((await device()).mdm_host_id).toBe('w1');
  });
  it('unlinked, or the connection deleted: nobody vouches any more, and by hand works again', async () => {
    expect((await link(intune, [{ deviceId: ALICE, hostId: null }])).status).toBe(200);
    expect(await device()).toMatchObject({
      managed: false,
      mdm_host_id: null,
      mdm_integration_id: null,
      mdm_compliant: null,
    });
    expect((await admin.patch(`/api/devices/${ALICE}`, { managed: true })).status).toBe(200);
    expect((await link(jamf, [{ deviceId: ALICE, hostId: '1' }])).status).toBe(200);
    expect(await device()).toMatchObject({
      managed: true,
      mdm_source: 'Jamf',
      mdm_compliant: null,
      disk_encrypted: true,
    });
    const r = await admin.del(`/api/integrations/${jamf}`);
    expect(r.body).toMatchObject({ devices: 1, stillManaged: 1 });
    expect((await device()).mdm_host_id).toBeNull();
  });
});
