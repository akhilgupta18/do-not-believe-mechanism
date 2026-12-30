/** Roadmap item 6, stage A: deeper device checks, from the settings page through the real agent to the access decision. */
import { signedBy } from '../helpers/deviceKey.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_DEEPER, type DeeperProfile } from '@dnb/policy';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import type { Facts } from '../../apps/agent/src/collectors.ts';
import type { Health } from '../../apps/agent/src/health.ts';
import { Client, codeForAgent, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let h: Harness;
let url = '';
let admin: Client;
let alice: Client;
let agent: DeviceAgent;
let id = '';
/** The computer: everything it COULD answer; like the real collector it hands out only what is asked for. */
let computer: Omit<Required<Health>, 'knownBadFiles' | 'startupEntries'> = {
  securityUpdates: { pending: 0 },
  restart: { needed: false },
  screenLock: { locks: true, afterMinutes: 5 },
  localAdmins: { accounts: [{ name: 'alice', via: 'group sudo' }] },
  appProtection: { on: true },
  secureBoot: { on: true },
  requiredSoftware: { checked: [], missing: [] },
  forbiddenSoftware: { checked: [], found: [] },
};
const installed = new Set(['curl', 'teamviewer']);
const asked: string[][] = [];
const collect = async (
  want: readonly string[],
  rules = { required: [] as string[], forbidden: [] as string[] },
): Promise<Facts> => {
  asked.push([...want]);
  computer = {
    ...computer,
    requiredSoftware: { checked: rules.required, missing: rules.required.filter((n) => !installed.has(n)) },
    forbiddenSoftware: {
      checked: rules.forbidden,
      found: rules.forbidden.filter((n) => installed.has(n)).map((name) => ({ name, via: 'package' })),
    },
  };
  return {
    osType: 'linux',
    osVersion: '24.04',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
    hostname: 'alice-pc',
    evidence: {},
    ...(want.length ? { health: Object.fromEntries(want.map((k) => [k, computer[k as keyof typeof computer]])) } : {}),
  };
};
const deeper = (over: Partial<DeeperProfile>) =>
  admin.patch('/api/settings', { posture: { deeper: { ...DEFAULT_DEEPER, ...over } } });
const stored = async () =>
  (await h.db.one<{ health: Record<string, any> | null }>(`SELECT health FROM devices WHERE id = $1`, [id]))!.health;
/** As if the settings had been changed long ago (agents had time to answer). */
const settled = () =>
  h.db.query(
    `UPDATE tenants SET settings = jsonb_set(settings, '{posture,deeper,since}', '"2026-01-01T00:00:00Z"') WHERE slug = 'demo'`,
  );
const newAgent = async () => {
  const a = new DeviceAgent({ stateDir: tempDir('dnb-deep-'), log: () => undefined, collect });
  const code = await codeForAgent(a, url, alice);
  return { a, r: await a.enroll(url, code, `pc ${code.slice(-4)}`) };
};
beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  admin = new Client(h.app);
  await admin.login('admin');
  alice = new Client(h.app);
  await alice.login('alice');
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  const n = await newAgent();
  agent = n.a;
  id = n.r.deviceId;
  expect((await admin.patch(`/api/devices/${id}`, { managed: true })).status).toBe(200);
});
afterAll(async () => {
  await h?.close();
});

describe('only what is switched on leaves the computer', () => {
  it('by default the agent is asked for nothing and sends nothing', async () => {
    const r = await agent.checkin();
    expect(r).toMatchObject({ status: 'healthy', collect: [] });
    expect(asked.every((a) => a.length === 0)).toBe(true);
    expect(await stored()).toBeNull();
  });

  it('a check that is switched on is answered at the next check-in, in the same go', async () => {
    expect(
      (await deeper({ secureBoot: { level: 'warn' }, screenLock: { level: 'block', maxMinutes: 10 } })).status,
    ).toBe(200);
    asked.length = 0;
    const r = await agent.checkin();
    expect(asked).toEqual([[], ['screenLock', 'secureBoot']]);
    expect(r.status).toBe('healthy');
    expect(await stored()).toEqual({ screenLock: { locks: true, afterMinutes: 5 }, secureBoot: { on: true } });
    expect(new DeviceAgent({ stateDir: agent.stateDir }).state!.collect).toEqual(['screenLock', 'secureBoot']); // remembered across restarts
  });

  it('whatever else an agent sends is not stored, and it cannot set its own waiting times', async () => {
    await deeper({ securityUpdates: { level: 'warn', graceDays: 7 } });
    const send = (health: object) =>
      h.app.inject({
        method: 'POST',
        url: '/api/device-agent/checkin',
        headers: signedBy(agent, '/api/device-agent/checkin'),
        payload: {
          osType: 'linux',
          osVersion: '24.04',
          diskEncrypted: true,
          edrRunning: true,
          firewallEnabled: true,
          health,
        },
      });
    expect(
      (
        await send({
          localAdmins: { accounts: [{ name: 'private', via: 'x' }] },
          securityUpdates: { pending: 2, since: '2030-01-01T00:00:00Z' },
        })
      ).statusCode,
    ).toBe(200);
    const s = await stored();
    expect(Object.keys(s!)).toEqual(['securityUpdates']);
    expect(Math.abs(Date.parse(s!.securityUpdates.since) - Date.now())).toBeLessThan(60_000);
    // One unusable answer counts as not reported; the disk, firewall and EDR facts of the same check-in still arrive.
    const bad = await send({ securityUpdates: { pending: -1 } });
    expect(bad.statusCode).toBe(200);
    expect(bad.json().failed).toEqual(['security_updates']);
    expect(await stored()).toBeNull();
  });

  it('switching a check off deletes its answers at once', async () => {
    await deeper({ localAdmins: { level: 'warn', allowed: [] }, secureBoot: { level: 'warn' } });
    await agent.checkin();
    expect(Object.keys((await stored())!).sort()).toEqual(['localAdmins', 'secureBoot']);
    await deeper({ secureBoot: { level: 'warn' } });
    expect(await stored()).toEqual({ secureBoot: { on: true } });
    await deeper({ os: ['windows'], secureBoot: { level: 'warn' } });
    expect(await stored()).toBeNull();
  });
});

describe('software rules (stage B)', () => {
  const rules = (required: string[], forbidden: string[]) =>
    deeper({
      requiredSoftware: { level: 'block', names: required },
      forbiddenSoftware: { level: 'block', names: forbidden },
    });
  it('names reach the agent and are judged in one go, also when only the list changes', async () => {
    await rules(['curl'], ['anydesk']);
    await settled();
    expect(await agent.checkin()).toMatchObject({
      status: 'healthy',
      software: { required: ['curl'], forbidden: ['anydesk'] },
    });
    await rules(['curl', 'openvpn'], ['anydesk', 'teamviewer']);
    await settled();
    asked.length = 0;
    expect(await agent.checkin()).toMatchObject({
      status: 'blocked',
      failed: ['required_software', 'forbidden_software'],
    });
    expect(asked).toHaveLength(2);
    const checks = (await admin.get(`/api/devices/${id}`)).body.history[0].checks as { id: string; message: string }[];
    expect(checks.find((c) => c.id === 'required_software')!.message).toBe('Required software is missing: openvpn');
    expect(checks.find((c) => c.id === 'forbidden_software')!.message).toBe(
      'Software your organization does not allow: teamviewer (package)',
    );
    installed.add('openvpn');
    installed.delete('teamviewer');
    asked.length = 0;
    expect((await agent.checkin()).status).toBe('healthy');
    expect(asked).toHaveLength(1);
  });
  it('an agent that names other software is ignored, and so is a malformed answer', async () => {
    const send = (health: object) =>
      h.app.inject({
        method: 'POST',
        url: '/api/device-agent/checkin',
        headers: signedBy(agent, '/api/device-agent/checkin'),
        payload: {
          osType: 'linux',
          osVersion: '24.04',
          diskEncrypted: true,
          edrRunning: true,
          firewallEnabled: true,
          health,
        },
      });
    expect(
      (await send({ forbiddenSoftware: { checked: ['anydesk'], found: [{ name: 'secret-diary', via: 'package' }] } }))
        .statusCode,
    ).toBe(200);
    expect(JSON.stringify(await stored())).not.toMatch(/diary/);
    expect(
      (await send({ forbiddenSoftware: { checked: [], found: [{ name: 'anydesk', via: '<script>' }] } })).statusCode,
    ).toBe(200);
    expect(await stored()).toBeNull();
  });
  it('refuses a name that would match everything, and one that is required and forbidden', async () => {
    expect((await rules(['*'], [])).status).toBe(400);
    expect((await rules(['curl'], ['CURL'])).status).toBe(400);
    expect(
      (
        await deeper({
          requiredSoftware: { level: 'off', names: ['curl'] },
          forbiddenSoftware: { level: 'warn', names: ['curl'] },
        })
      ).status,
    ).toBe(200); // only one of them is on
    expect((await rules(['a b c'], [])).status).toBe(400);
  });
});

describe('a running agent and other dnb-agent commands', () => {
  it('never writes an older state over a newer one (enrolled again, or opted out of browser certificates)', async () => {
    await deeper({});
    const { a } = await newAgent();
    await a.checkin();
    const other = new DeviceAgent({ stateDir: a.stateDir, log: () => undefined, collect }); // e.g. `sudo dnb-agent browser-cert --off`
    await other.browserCert(false);
    await deeper({ secureBoot: { level: 'warn' } });
    await a.checkin();
    expect(new DeviceAgent({ stateDir: a.stateDir }).state).toMatchObject({
      browserCertOff: true,
      collect: ['secureBoot'],
    });
    const code = await codeForAgent(other, url, alice);
    const again = await other.enroll(url, code, 'again');
    await deeper({ appProtection: { level: 'warn' } });
    await a.checkin();
    const disk = new DeviceAgent({ stateDir: a.stateDir }).state!;
    expect(disk.deviceId).toBe(again.deviceId);
    expect(disk.token).toBe(other.state!.token);
  });
});

describe('what the answers do', () => {
  const open = async () => {
    const r = await alice.post('/api/portal/apps/app_gitlab/access');
    return r.status;
  };
  it('a failed check warns or blocks, says why, and reaches the access decision', async () => {
    await deeper({ localAdmins: { level: 'warn', allowed: ['itadmin'] } });
    await settled();
    expect((await agent.checkin()).status).toBe('warning');
    const checks = (await admin.get(`/api/devices/${id}`)).body.history[0].checks as {
      id: string;
      message: string;
      severity: string;
    }[];
    expect(checks.find((c) => c.id === 'local_admins')).toMatchObject({
      severity: 'advisory',
      message: 'Accounts with administrator rights that are not approved: alice (group sudo)',
    });
    await h.db.query(
      `UPDATE devices SET browser_token_hashes = ARRAY[encode(sha256('deep-browser'::bytea), 'hex')] WHERE id = $1`,
      [id],
    );
    alice.cookies.set('dnb_device', 'deep-browser');
    expect(await open()).toBe(403); // the policy wants a healthy device…
    await h.db.query(
      `UPDATE policies SET conditions = jsonb_set(conditions, '{device}', '"healthy_or_warning"') WHERE id = 'pol_eng_code'`,
    );
    expect(await open()).toBe(201); // …or accepts one with warnings
    await deeper({ localAdmins: { level: 'block', allowed: ['itadmin'] } });
    await settled();
    expect((await agent.checkin()).status).toBe('blocked');
    const denied = await alice.post('/api/portal/apps/app_gitlab/access');
    expect(denied.status).toBe(403);
    expect(JSON.stringify(denied.body)).toMatch(/administrator accounts/);
    // Approved by name: healthy again without waiting for the computer.
    await deeper({ localAdmins: { level: 'block', allowed: ['Alice'] } });
    await settled();
    await agent.checkin();
    expect(await open()).toBe(201);
  });

  it('updates may wait for the grace period, counted from the first sighting', async () => {
    await deeper({ securityUpdates: { level: 'block', graceDays: 3 } });
    await settled();
    computer = { ...computer, securityUpdates: { pending: 4 } };
    expect((await agent.checkin()).status).toBe('healthy');
    await h.db.query(
      `UPDATE devices SET health = jsonb_set(health, '{securityUpdates,since}', to_jsonb((now() - interval '4 days')::text)) WHERE id = $1`,
      [id],
    );
    expect(await agent.checkin()).toMatchObject({ status: 'blocked', failed: ['security_updates'] });
    computer = { ...computer, securityUpdates: { pending: 0 } };
    expect((await agent.checkin()).status).toBe('healthy');
  });

  it('an agent that never answers (too old, or tampered with) only gets half an hour', async () => {
    await deeper({ appProtection: { level: 'block' } });
    const silent = () =>
      h.app.inject({
        method: 'POST',
        url: '/api/device-agent/checkin',
        headers: signedBy(agent, '/api/device-agent/checkin'),
        payload: { osType: 'linux', osVersion: '24.04', diskEncrypted: true, edrRunning: true, firewallEnabled: true },
      });
    expect((await silent()).json().status).toBe('warning');
    await settled();
    expect((await silent()).json()).toMatchObject({ status: 'blocked', failed: ['app_protection'] });
  });

  it('a new computer answers during enrollment, so it does not start out unchecked', async () => {
    await deeper({ appProtection: { level: 'block' } });
    await settled();
    const { r } = await newAgent();
    expect((r.posture as { failed?: string[] }).failed).toEqual(['managed']);
  });

  it('saving the same profile again does not restart the half hour; the browser cannot set it', async () => {
    const since = async () => (await admin.get('/api/settings')).body.settings.posture.deeper.since as string;
    await deeper({ appProtection: { level: 'block' } });
    await settled();
    await deeper({ appProtection: { level: 'block' } });
    expect(await since()).toBe('2026-01-01T00:00:00Z');
    await deeper({ appProtection: { level: 'block' }, since: '2099-01-01T00:00:00Z' } as never);
    expect(await since()).toBe('2026-01-01T00:00:00Z');
    // Saving other posture settings (an older console doesn't know about these checks) keeps them.
    await admin.patch('/api/settings', { posture: { requireFirewall: true } });
    expect((await admin.get('/api/settings')).body.settings.posture.deeper.appProtection.level).toBe('block');
  });
});
