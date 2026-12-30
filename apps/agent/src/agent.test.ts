/**
 * Device agent end to end against the real API: portal enrollment code → agent enroll (local key,
 * CSR) → browser binding → check-ins → certificate renewal with a new key → revocation stops it.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { createPrivateKey, X509Certificate } from 'node:crypto';
import { AGENT_VERSION, DeviceAgent, AgentError, defaultStateDir } from './agent.ts';
import { fileKeyStore } from './keyStore.ts';
import type { BrowserCertInput } from './browserCert.ts';
import { DEFAULT_DEEPER } from '@dnb/policy';
import { nssDatabases } from './browserCert.ts';
import type { Facts } from './collectors.ts';
import type { HealthRules } from './health.ts';
import { Client, codeForAgent, createHarness, type Harness } from '../../../tests/helpers/harness.ts';
import { memoryKeys } from '../../../tests/helpers/certify.ts';
import { tempDir } from '../../../tests/helpers/tmp.ts';

let h: Harness;
let url = '';
const healthy: Facts = {
  osType: 'macos',
  osVersion: '26.5',
  diskEncrypted: true,
  edrRunning: true,
  firewallEnabled: true,
  serialNumber: 'C02TEST',
  hostname: 'alice-mbp',
  evidence: { disk: 'FileVault is On.' },
};
let facts = { ...healthy };
const quiet = () => undefined;
beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
});
afterAll(async () => {
  await h?.close();
});

describe('device agent', () => {
  let alice: Client;
  let enrollmentId = '';
  let code = '';
  let agent: DeviceAgent;
  let deviceId = '';
  let claimUrl = '';

  it('the agent starts: a link with the hash of its secret; the portal issues a single-use code for that agent', async () => {
    alice = new Client(h.app);
    await alice.login('alice');
    agent = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts });
    const link = await agent.beginEnroll(url);
    expect(link).toMatch(/^http:\/\/localhost:5173\/portal\/device\?enroll=[\w-]{43}$/);
    if (process.platform !== 'win32')
      expect(statSync(join(agent.stateDir, 'enrollment.json')).mode & 0o777).toBe(0o600); // the secret stays private
    expect((await alice.post('/api/portal/devices/enrollments', {})).status).toBe(400); // no link, no code
    const r = await alice.post('/api/portal/devices/enrollments', {
      challenge: new URL(link).searchParams.get('enroll'),
    });
    expect(r.status).toBe(201);
    ({ id: enrollmentId, code } = r.body);
    expect(code).toMatch(/^[A-Z2-7]{5}-[A-Z2-7]{5}$/);
    expect(r.body.command).toBeUndefined();
    expect((await alice.get(`/api/portal/devices/enrollments/${enrollmentId}`)).body.status).toBe('pending');
  });

  it('enrolls with a key generated on the device; the certificate is bound to it; state is private', async () => {
    // Someone who saw the code runs their own agent: it has another secret, and the code is no use to it.
    const thief = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts });
    await thief.beginEnroll(url);
    await expect(thief.enroll(url, code, 'Not Alice')).rejects.toMatchObject({ status: 401 });
    const r = await agent.enroll(url, code.toLowerCase(), 'Alice MacBook'); // as typed
    expect(() => statSync(join(agent.stateDir, 'enrollment.json'))).toThrow(); // the secret is gone once used
    deviceId = r.deviceId;
    claimUrl = r.claimUrl!;
    // Healthy facts, but "managed" is an admin/MDM attestation the agent can never make itself.
    expect(r.posture).toMatchObject({ status: 'blocked', failed: ['managed'] });
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.patch(`/api/devices/${r.deviceId}`, { managed: true })).status).toBe(200);
    if (process.platform !== 'win32') expect(statSync(agent.statePath).mode & 0o777).toBe(0o600); // Windows: the folder's ACL (tests/windows/install.ps1)
    const cert = new X509Certificate(agent.state!.certPem!);
    expect(cert.checkPrivateKey(createPrivateKey(agent.state!.keyPem))).toBe(true);
    const row = await h.db.one<{
      user_id: string;
      managed: boolean;
      agent_version: string;
      serial_number: string;
      cert_fingerprint: string | null;
    }>(`SELECT user_id, managed, agent_version, serial_number, cert_fingerprint FROM devices WHERE id = $1`, [
      deviceId,
    ]);
    expect(row).toMatchObject({
      user_id: 'usr_alice',
      managed: true,
      agent_version: AGENT_VERSION,
      serial_number: 'C02TEST',
    }); // managed only after the admin attestation above
    expect(row!.cert_fingerprint).toBeTruthy();
    // The code is single-use; and an agent that didn't start (no secret) is told how to.
    await expect(
      new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts }).enroll(url, code),
    ).rejects.toThrow(/Start with "dnb-agent enroll --url/);
  });

  it('only the claim link opened on the enrolled machine binds a browser (not the browser that asked for the code)', async () => {
    const s = await alice.get(`/api/portal/devices/enrollments/${enrollmentId}`);
    expect(s.body).toMatchObject({
      status: 'completed',
      claimed: false,
      device: { id: deviceId, name: 'Alice MacBook' },
    });
    expect([...alice.cookies.keys()].some((k) => k.endsWith('dnb_device'))).toBe(false); // polling binds nothing
    expect(claimUrl).toMatch(/\/portal\/device\/claim#dnbcl_/);
    const token = claimUrl.split('#')[1]!;
    // Another user cannot use Alice's link; the link works once, for Alice only.
    const bob = new Client(h.app);
    await bob.login('bob', { mfa: false });
    expect((await bob.post('/api/portal/devices/claim', { token })).status).toBe(404);
    const browserOnDevice = new Client(h.app);
    await browserOnDevice.login('alice');
    expect((await browserOnDevice.post('/api/portal/devices/claim', { token })).status).toBe(200);
    expect((await browserOnDevice.post('/api/portal/devices/claim', { token })).status).toBe(404);
    const cookie = [...browserOnDevice.cookies.entries()].find(([k]) => k.endsWith('dnb_device'))?.[1];
    expect(cookie).toBeTruthy();
    expect(cookie).not.toBe(agent.state!.token);
    expect((await browserOnDevice.get('/api/portal/me')).body.device).toMatchObject({
      id: deviceId,
      posture: 'healthy',
    });
    // `dnb-agent claim` issues a fresh single-use link for another browser on the same machine.
    const again = (await agent.claimLink()).claimUrl;
    expect(again).not.toBe(claimUrl);
    expect((await alice.post('/api/portal/devices/claim', { token: again.split('#')[1] })).status).toBe(200);
  });

  it('check-ins update posture from real facts; certificate renewal rotates the key', async () => {
    facts = { ...healthy, diskEncrypted: false };
    expect((await agent.checkin()).status).toBe('blocked');
    facts = { ...healthy };
    expect((await agent.checkin()).status).toBe('healthy');
    const oldKey = agent.state!.keyPem;
    const oldCert = agent.state!.certPem;
    expect(await agent.renewIfDue()).toBe(false); // fresh certificate: not due
    const later = new Date(agent.state!.certNotAfter!).getTime() - 24 * 3600_000; // one day before expiry
    expect(await agent.renewIfDue(later)).toBe(true);
    expect(agent.state!.keyPem).not.toBe(oldKey);
    expect(agent.state!.certPem).not.toBe(oldCert);
  });

  it('expired codes are refused; revocation stops the running agent', async () => {
    const late = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts });
    const lateCode = await codeForAgent(late, url, alice);
    const row = (await h.db.one<{ id: string }>(
      `UPDATE device_enrollments SET expires_at = now() - interval '1 second' WHERE id = (SELECT id FROM device_enrollments ORDER BY created_at DESC LIMIT 1) RETURNING id`,
    ))!;
    await expect(late.enroll(url, lateCode)).rejects.toBeInstanceOf(AgentError);
    expect((await alice.get(`/api/portal/devices/enrollments/${row.id}`)).body.status).toBe('expired');

    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.post(`/api/devices/${deviceId}/revoke-certificate`)).status).toBe(200);
    const logs: string[] = [];
    const again = new DeviceAgent({
      stateDir: agent.stateDir,
      log: (_l, m) => logs.push(m),
      collect: async () => facts,
    });
    await again.run(60_000);
    expect(again.running).toBe(false);
    expect(logs.join(' ')).toMatch(/revoked/);
  });

  it('dnb-agent enroll: the link only for scripts; asked for the code at a console, it enrolls', async () => {
    const { enrollCommand } = await import('./enrollCommand.ts');
    const lines: string[] = [];
    const opened: string[] = [];
    const scripted = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts });
    expect(
      await enrollCommand(
        scripted,
        { url, begin: true },
        { print: (l) => lines.push(l), ask: async () => 'never asked', open: (l) => opened.push(l) },
      ),
    ).toBeNull();
    expect(lines.join('\n')).toMatch(
      /\/portal\/device\?enroll=[\w-]{43}[\s\S]*Then run: dnb-agent enroll --url .* --code/,
    );
    expect(opened).toEqual([]);
    const atConsole = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts });
    const r = await enrollCommand(
      atConsole,
      { url, name: 'Console laptop', browserCert: false },
      {
        print: (l) => lines.push(l),
        open: (l) => opened.push(l),
        // The person opens the link it printed, and types the code the portal shows.
        ask: async () =>
          (
            await alice.post('/api/portal/devices/enrollments', {
              challenge: new URL(opened.at(-1)!).searchParams.get('enroll'),
            })
          ).body.code,
      },
    );
    expect(r?.deviceId).toMatch(/^dev_/);
    expect(opened).toHaveLength(1);
    const done = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts });
    const code = await codeForAgent(done, url, alice);
    expect((await enrollCommand(done, { url, code }, { print: () => undefined }))?.deviceId).toMatch(/^dev_/); // the second step of a script
  });

  it('refuses plain http to non-local control planes', async () => {
    await expect(
      new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet, collect: async () => facts }).beginEnroll(
        'http://cp.example.com',
      ),
    ).rejects.toThrow(/https/);
  });

  it('enrolls THIS machine with its real collected facts (no stubs)', async () => {
    if (process.platform !== 'linux' && process.platform !== 'darwin' && process.platform !== 'win32') return;
    const real = new DeviceAgent({ stateDir: tempDir('dnba-'), log: quiet });
    const e = await real.enroll(url, await codeForAgent(real, url, alice));
    const row = await h.db.one<{ os_type: string; os_version: string; hostname: string }>(
      `SELECT os_type, os_version, hostname FROM devices WHERE id = $1`,
      [e.deviceId],
    );
    expect(row!.os_type).toBe(e.facts.osType);
    expect(row!.hostname).toBe((await import('node:os')).hostname());
    expect(e.facts.evidence.disk).toBeTruthy();
    expect((await real.checkin()).status).toMatch(/healthy|warning|blocked/);
  });
});

it('enrolling with sudo stores the device where the service looks for it', async () => {
  const { readFileSync } = await import('node:fs');
  const packaged = (f: string) => readFileSync(`apps/agent/packaging/${f}`, 'utf8');
  expect(packaged('dnb-agent.service')).toContain(`DNB_AGENT_STATE_DIR=${defaultStateDir('linux', true)}\n`);
  expect(packaged('com.donotbelieve.agent.plist')).toContain(`<string>${defaultStateDir('darwin', true)}</string>`);
  expect(defaultStateDir('linux', false)).toMatch(/dnb-agent$/);
  expect(defaultStateDir('linux', false)).not.toBe(defaultStateDir('linux', true));
});

describe('device agent: certificate for browsers', () => {
  const store = () => {
    const calls: { op: 'install' | 'remove'; certPem?: string; previousCertPem?: string; uid?: number }[] = [];
    return {
      calls,
      browserStore: {
        makeKey: memoryKeys().makeKey,
        install: (i: { certPem: string; previousCertPem?: string; uid?: number }) => {
          calls.push({ op: 'install', certPem: i.certPem, previousCertPem: i.previousCertPem, uid: i.uid });
          return [{ store: 'test', ok: true }];
        },
        remove: (i: { certPem?: string }) => {
          calls.push({ op: 'remove', certPem: i.certPem });
          return [{ store: 'test', ok: true }];
        },
      },
    };
  };
  // A person can have ten devices: the earlier ones of these tests make room.
  const newCode = async (a: DeviceAgent) => {
    const c = new Client(h.app);
    await c.login('alice');
    await h.db.query(
      `UPDATE devices SET deleted_at = now() WHERE user_id = (SELECT id FROM users WHERE email LIKE 'alice@%' LIMIT 1) AND deleted_at IS NULL AND created_at < (SELECT max(created_at) FROM devices WHERE deleted_at IS NULL)`,
    );
    return codeForAgent(a, url, c);
  };

  it('installs at enrollment, replaces after each renewal, and can be switched off and on again', async () => {
    const s = store();
    const a = new DeviceAgent({
      stateDir: tempDir('dnbb-'),
      log: quiet,
      collect: async () => facts,
      browserStore: s.browserStore,
    });
    const r = await a.enroll(url, await newCode(a), 'Browser laptop');
    expect(r.browser).toEqual([{ store: 'test', ok: true }]);
    expect(s.calls).toEqual([
      { op: 'install', certPem: a.state!.browserCertPem, previousCertPem: undefined, uid: undefined },
    ]);
    const first = a.state!.browserCertPem;
    expect(first).not.toBe(a.state!.certPem);
    expect(await a.renewIfDue(Date.now(), true)).toBe(true);
    expect(s.calls[1]).toEqual({
      op: 'install',
      certPem: a.state!.browserCertPem,
      previousCertPem: first,
      uid: undefined,
    });
    await a.browserCert(false);
    expect(s.calls[2]).toMatchObject({ op: 'remove', certPem: a.state!.browserCertPem });
    expect(a.state!.browserCertOff).toBe(true);
    await a.renewIfDue(Date.now(), true);
    expect(s.calls).toHaveLength(3); // opted out: renewals leave the browsers alone
    await a.browserCert(true);
    expect(s.calls[3]).toMatchObject({ op: 'install', certPem: a.state!.browserCertPem });
    expect(a.state!.browserCertOff).toBe(false);
  });

  it.skipIf(process.platform === 'win32')('with sudo it remembers the person by number, never by a name', async () => {
    const { vi } = await import('vitest');
    const s = store();
    const stateDir = tempDir('dnbb-');
    const a = new DeviceAgent({ stateDir, log: quiet, collect: async () => facts, browserStore: s.browserStore });
    const root = vi.spyOn(process, 'getuid').mockReturnValue(0);
    vi.stubEnv('SUDO_UID', '1234');
    vi.stubEnv('SUDO_USER', '-G');
    try {
      await a.enroll(url, await newCode(a), 'Sudo');
    } finally {
      root.mockRestore();
      vi.unstubAllEnvs();
    }
    expect(a.state!.browserUid).toBe(1234);
    expect(Object.values(a.state!)).not.toContain('-G');
    expect(s.calls.at(-1)!.uid).toBe(1234);
    await a.renewIfDue(Date.now(), true);
    expect(s.calls.at(-1)!.uid).toBe(1234); // renewals go to the same person's store
  });

  it('enrolled again while a check-in was still looking: nothing is sent or kept for the old device, and the service goes on', async () => {
    const { readFileSync } = await import('node:fs');
    const stateDir = tempDir('dnbb-');
    const logs: string[] = [];
    let hold: Promise<void> | undefined;
    let during: (() => Promise<void>) | undefined;
    const collect = async (_w: readonly string[], r?: HealthRules) => {
      const todo = during;
      during = undefined;
      if (todo) {
        await todo();
        r!.baseline!.save({ at: '2026-01-01T00:00:00Z', known: { old: 'x' } });
      }
      await hold;
      return facts;
    };
    const service = new DeviceAgent({ stateDir, log: (_l, m) => logs.push(m), collect });
    await service.enroll(url, await newCode(service), 'Old');
    const old = service.state!.deviceId;
    const c = new Client(h.app);
    await c.login('alice');
    during = async () => {
      expect((await c.del(`/api/portal/devices/${old}`)).status).toBe(200);
      const fresh = new DeviceAgent({ stateDir, log: quiet, collect: async () => facts });
      await fresh.enroll(url, await newCode(fresh), 'New');
    };
    await service.run(60_000);
    expect(service.running).toBe(true);
    expect(service.wasRevoked).toBe(false);
    service.stop();
    expect(service.state!.deviceId).not.toBe(old);
    expect(logs).toContain('enrolled again meanwhile: starting over');
    expect(() => readFileSync(`${stateDir}/startup.json`)).toThrow(); // the old device's record was not written over the new one's
    // The refusal itself can also arrive for the old credential (removed and enrolled again between two requests).
    const now = service.state!.deviceId;
    hold = undefined;
    const real = service.renewIfDue.bind(service);
    service.renewIfDue = async () => {
      service.renewIfDue = real;
      expect((await c.del(`/api/portal/devices/${now}`)).status).toBe(200);
      const r = service.claimLink();
      const other = new DeviceAgent({ stateDir, log: quiet, collect: async () => facts });
      const refused = await r.catch((e) => e);
      await other.enroll(url, await newCode(other), 'Newer');
      throw refused;
    };
    await service.run(60_000);
    expect(service.running).toBe(true);
    service.stop();
    expect(logs).toContain('enrolled again meanwhile: going on with the new device');
  });

  it('enrolling shows its result first: the browsers get the certificate before the checks, and nothing searches the files', async () => {
    const order: string[] = [];
    const s = store();
    const asked: (number | undefined)[] = [];
    const install = s.browserStore.install;
    s.browserStore.install = (i) => {
      order.push('browser');
      return install(i);
    };
    const admin = new Client(h.app);
    await admin.login('admin');
    const set = (level: 'off' | 'block') =>
      admin.patch('/api/settings', { posture: { deeper: { ...DEFAULT_DEEPER, knownBadFiles: { level } } } });
    expect((await set('block')).status).toBe(200);
    try {
      const a = new DeviceAgent({
        stateDir: tempDir('dnbb-'),
        log: quiet,
        browserStore: s.browserStore,
        collect: async (w, r) => {
          if (w.length) {
            order.push('checks');
            asked.push(r!.searchMs);
          }
          return {
            ...facts,
            osType: 'linux' as const,
            ...(w.length && r!.badFiles
              ? { health: { knownBadFiles: { found: null, unfinished: true as const } } }
              : {}),
          };
        },
      });
      const r = await a.enroll(url, await newCode(a), 'Quick');
      expect(order).toEqual(['browser', 'checks']);
      expect(asked).toEqual([0]);
      expect(a.rules().searchMs).toBe(20_000); // afterwards, as for a command run by hand: the service's 20 seconds, not 10 minutes
      expect(r.posture).toMatchObject({ failed: expect.arrayContaining(['known_bad_files']) });
    } finally {
      await set('off');
    }
  });

  it('re-enrolling removes the earlier device certificate from the browsers', async () => {
    const s = store();
    const a = new DeviceAgent({
      stateDir: tempDir('dnbb-'),
      log: quiet,
      collect: async () => facts,
      browserStore: s.browserStore,
    });
    await a.enroll(url, await newCode(a), 'First');
    const old = { id: a.state!.deviceId, cert: a.state!.browserCertPem };
    await a.enroll(url, await newCode(a), 'Second');
    expect(a.state!.deviceId).not.toBe(old.id);
    expect(s.calls.map((c) => c.op)).toEqual(['install', 'install', 'remove']);
    expect(s.calls[2]).toMatchObject({ op: 'remove', certPem: old.cert });
  });
  it('while DNB cannot be reached, the service makes no keys for browsers; afterwards it does', async () => {
    const s = store();
    let made = 0;
    const stateDir = tempDir('dnbb-');
    const agent = () =>
      new DeviceAgent({
        stateDir,
        log: quiet,
        collect: async () => facts,
        browserStore: {
          ...s.browserStore,
          makeKey: () => {
            made++;
            return { store: 'w', ok: false, later: true, detail: 'locked' };
          },
        },
      });
    const a = agent();
    await a.enroll(url, await newCode(a), 'Offline');
    expect(a.state!.browserPending).toEqual({});
    const round = async (to: string) => {
      const file = join(stateDir, 'state.json');
      writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), url: to }));
      made = 0;
      const b = agent();
      await b.run(60_000);
      b.stop();
      return made;
    };
    expect(await round('http://127.0.0.1:9')).toBe(0);
    expect(await round(url)).toBe(1);
  });
  it('a key that the store made is taken back when no certificate comes for it', async () => {
    const s = store();
    const dropped: string[] = [];
    const key = await fileKeyStore.newKey('browser');
    let csr = 'not a request';
    const a = new DeviceAgent({
      stateDir: tempDir('dnbb-'),
      log: quiet,
      collect: async () => facts,
      browserStore: {
        ...s.browserStore,
        makeKey: () => ({ csr, keyName: 'theirs' }),
        dropKey: (i) => dropped.push(i.keyName),
      },
    });
    await a.enroll(url, await newCode(a), 'Drop');
    expect(dropped).toEqual(['theirs']);
    expect(s.calls).toEqual([]);
    expect(a.state!.browserPending).toEqual({});
    csr = key.csr;
    expect((await a.syncBrowserCert())![0]).toMatchObject({ ok: true });
    expect(dropped).toHaveLength(1);
  });
  it("the security chip for the browsers' key, once chosen, is asked for again at the next certificate and after enrolling again, until it is switched off", async () => {
    const s = store();
    const asked: (boolean | undefined)[] = [];
    const a = new DeviceAgent({
      stateDir: tempDir('dnbb-'),
      log: quiet,
      collect: async () => facts,
      browserStore: {
        ...s.browserStore,
        makeKey: (i) => {
          asked.push(i.tpm);
          return s.browserStore.makeKey();
        },
      },
    });
    await a.enroll(url, await newCode(a), 'Chip 1');
    await a.browserCert(true, undefined, true);
    await a.browserCert(true);
    await a.enroll(url, await newCode(a), 'Chip 2');
    await a.browserCert(true, undefined, false);
    await a.browserCert(true);
    expect(asked.map(Boolean)).toEqual([false, true, true, true, false, false]);
  });

  it('--no-browser-cert at enrollment: nothing installed; a failing store never breaks enrollment or renewal', async () => {
    const s = store();
    const off = new DeviceAgent({
      stateDir: tempDir('dnbb-'),
      log: quiet,
      collect: async () => facts,
      browserStore: s.browserStore,
    });
    expect((await off.enroll(url, await newCode(off), 'No browser', { browserCert: false })).browser).toBeUndefined();
    expect(s.calls).toHaveLength(0);
    const logs: string[] = [];
    const broken = new DeviceAgent({
      stateDir: tempDir('dnbb-'),
      log: (_l, m) => logs.push(m),
      collect: async () => facts,
      browserStore: {
        makeKey: memoryKeys().makeKey,
        install: () => {
          throw new Error('keychain locked');
        },
        remove: () => [],
      },
    });
    const r = await broken.enroll(url, await newCode(broken), 'Broken store');
    expect(r.browser).toEqual([
      { store: 'browser certificate store', ok: false, later: true, detail: 'keychain locked' },
    ]);
    expect(await broken.renewIfDue(Date.now(), true)).toBe(true);
    expect(logs.filter((m) => m === 'could not install the device certificate for browsers')).toHaveLength(1);
  });
});

describe('a proxy or maintenance page that answers 200 with a web page', () => {
  it('replaces neither the key nor the enrollment', async () => {
    const page = createServer((_q, r) => {
      r.setHeader('content-type', 'text/html');
      r.end('<h1>Back soon</h1>');
    });
    await new Promise<void>((r) => page.listen(0, '127.0.0.1', () => r()));
    const away = `http://127.0.0.1:${(page.address() as { port: number }).port}`;
    const stateDir = tempDir('dnba-page-');
    try {
      writeFileSync(
        join(stateDir, 'state.json'),
        JSON.stringify({
          url: away,
          deviceId: 'dev_x',
          token: 'dnbdev_x',
          keyPem: 'the-key',
          certPem: undefined,
          enrolledAt: new Date().toISOString(),
        }),
      );
      const before = readFileSync(join(stateDir, 'state.json'), 'utf8');
      const a = new DeviceAgent({ stateDir, log: () => undefined, collect: async () => facts });
      await expect(a.renewIfDue(Date.now(), true)).rejects.toThrow(/did not come from the control plane/);
      await expect(a.checkin()).rejects.toThrow(/did not come from/);
      writeFileSync(
        join(stateDir, 'enrollment.json'),
        JSON.stringify({ url: away, verifier: 'v', startedAt: new Date().toISOString() }),
      );
      await expect(a.enroll(away, 'AAAAA-BBBBB')).rejects.toThrow(/did not come from/);
      expect(readFileSync(join(stateDir, 'state.json'), 'utf8')).toBe(before);
    } finally {
      page.close();
    }
  });
});

it('a damaged state file (a power cut) is said, and enrolling again replaces it', async () => {
  const stateDir = tempDir('dnba-cut-');
  writeFileSync(join(stateDir, 'state.json'), '');
  const a = new DeviceAgent({ stateDir, log: () => undefined, collect: async () => facts });
  await expect(a.checkin()).rejects.toThrow(/is damaged\. Enroll this computer again/);
  const c = new Client(h.app);
  await c.login('alice');
  await a.enroll(url, await codeForAgent(a, url, c), 'Again');
  await expect(a.checkin()).resolves.toBeTruthy();
});

describe('browser certificates: what the service and an administrator do at the same time', () => {
  type Store = NonNullable<NonNullable<ConstructorParameters<typeof DeviceAgent>[0]>['browserStore']>;
  const enrolled = async (stateDir: string, browserStore: Store, logs: string[] = []) => {
    const a = new DeviceAgent({ stateDir, log: (_l, m) => logs.push(m), collect: async () => facts, browserStore });
    const c = new Client(h.app);
    await c.login('alice');
    await h.db.query(`UPDATE devices SET deleted_at = now() WHERE user_id = 'usr_alice' AND deleted_at IS NULL`);
    await a.enroll(url, await codeForAgent(a, url, c), 'Browser laptop');
    return a;
  };
  it('a store that is not there yet is tried again, said once, and the certificate it still holds is taken out then', async () => {
    let ready = true;
    const calls: (string | undefined)[] = [];
    const logs: string[] = [];
    const a = await enrolled(
      tempDir('dnbb-'),
      {
        makeKey: memoryKeys().makeKey,
        install: (i) => {
          calls.push(i.previousCertPem);
          return [{ store: 't', ok: ready, ...(ready ? {} : { later: true, detail: 'nobody is signed in' }) }];
        },
        remove: () => [],
      },
      logs,
    );
    const inStore = a.state!.browserCertPem;
    ready = false;
    await a.renewIfDue(Date.now(), true);
    await a.renewIfDue(Date.now(), true); // the second one also asks for the one that is really there
    expect(calls.slice(1)).toEqual([inStore, inStore]);
    expect(logs.filter((m) => /could not install/.test(m))).toHaveLength(1);
    ready = true;
    (a as unknown as { triedStoreAt: number }).triedStoreAt = 0;
    await a.run(60_000);
    a.stop();
    expect(calls.at(-1)).toBe(inStore);
    expect(a.state!.browserPending).toBeUndefined();
  });
  it('the running service never undoes an opt-out, or a new enrollment', async () => {
    const stateDir = tempDir('dnbb-');
    let during: (() => unknown) | undefined;
    let installs = 0;
    const store: Store = {
      makeKey: memoryKeys().makeKey,
      install: () => {
        installs++;
        const f = during;
        during = undefined;
        void f?.();
        return [{ store: 't', ok: false, later: true }];
      },
      remove: () => [{ store: 't', ok: true }],
    };
    const service = await enrolled(stateDir, store);
    const again = () => {
      (service as unknown as { triedStoreAt: number }).triedStoreAt = 0;
    };
    const onDisk = () => JSON.parse(readFileSync(join(stateDir, 'state.json'), 'utf8'));
    expect(onDisk().browserPending).toBeTruthy();
    const byHand = () =>
      new DeviceAgent({ stateDir, log: quiet, collect: async () => facts, browserStore: store }).browserCert(false);
    await byHand();
    again();
    const before = installs;
    await service.run(60_000);
    service.stop();
    expect(onDisk().browserCertOff).toBe(true);
    expect(installs).toBe(before);
    // Switched off while the store was still busy.
    await new DeviceAgent({ stateDir, log: quiet, collect: async () => facts, browserStore: store }).browserCert(true);
    during = byHand;
    again();
    await service.run(60_000);
    service.stop();
    expect(onDisk().browserCertOff).toBe(true);
    // Enrolled again in the same folder.
    await new DeviceAgent({ stateDir, log: quiet, collect: async () => facts, browserStore: store }).browserCert(true);
    const old = service.state!.deviceId;
    const fresh = await enrolled(stateDir, store);
    again();
    await service.run(60_000);
    service.stop();
    expect(fresh.state!.deviceId).not.toBe(old);
    expect(onDisk().token).toBe(fresh.state!.token);
  });
  it("browsers never get the agent's key; one that can't be put in yet is kept, not issued again; a store that makes its own is asked", async () => {
    const got: BrowserCertInput[] = [];
    let ready = false;
    const stateDir = tempDir('dnbb-');
    const theirs = memoryKeys();
    const a = await enrolled(stateDir, {
      makeKey: theirs.makeKey,
      install: (i) => {
        got.push(i);
        return [
          { store: 't', ok: ready, ...(ready ? {} : { later: true, detail: 'the person is not signed in now' }) },
        ];
      },
      remove: () => [],
    });
    const issued = async () =>
      (await h.db.one<{ n: number }>(`SELECT jsonb_array_length(browser_certs) AS n FROM devices WHERE id = $1`, [
        a.state!.deviceId,
      ]))!.n;
    await a.syncBrowserCert();
    ready = true;
    await a.syncBrowserCert();
    expect(got).toHaveLength(3);
    expect(new Set(got.map((x) => x.certPem)).size).toBe(1);
    expect(await issued()).toBe(1);
    const key = theirs.keys.get(got[0]!.keyName)!;
    expect(new X509Certificate(got[0]!.certPem).checkPrivateKey(createPrivateKey(key))).toBe(true);
    expect(new X509Certificate(got[0]!.certPem).checkPrivateKey(createPrivateKey(a.state!.keyPem))).toBe(false);
    // The agent never had it, nor keeps anything of it.
    expect(a.state!.browserPending).toBeUndefined();
    expect(readFileSync(join(stateDir, 'state.json'), 'utf8')).not.toContain(key.split('\n')[1]!);

    const asked: BrowserCertInput[] = [];
    let refused = false;
    const windows: Store = {
      makeKey: () => {
        if (refused)
          return { store: 'w', ok: false, later: true, detail: 'the person is not signed in to Windows now' };
        return { csr: made.csr, keyName: 'theirs' };
      },
      install: (i) => {
        asked.push(i);
        return [{ store: 'w', ok: true }];
      },
      remove: () => [],
    };
    const made = await fileKeyStore.newKey('browser');
    const w = new DeviceAgent({ stateDir, log: quiet, collect: async () => facts, browserStore: windows });
    expect(await w.syncBrowserCert()).toEqual([{ store: 'w', ok: true }]);
    expect(asked[0]).toMatchObject({ keyName: 'theirs', previousCertPem: got[0]!.certPem });
    const before = await issued();
    refused = true;
    expect((await w.syncBrowserCert())![0]).toMatchObject({ ok: false, later: true });
    expect(await issued(), 'nothing is issued for a key that is not there').toBe(before);
    expect(w.state!.browserCertPem, 'what is in the browsers stays known').toBe(asked[0]!.certPem);
  });
  it('several browsers (Linux): each gets a certificate of its own; only those that are missing are tried again; none is shortened by another', async () => {
    const mine = memoryKeys();
    const bad = new Set(['/b']);
    const got: BrowserCertInput[] = [];
    const dropped: string[] = [];
    const store: Store = {
      stores: () => ['/a', '/b', '/c'],
      makeKey: mine.makeKey,
      dropKey: (i) => dropped.push(`${i.store} ${i.keyName}`),
      install: (i) => {
        got.push(i);
        return [{ store: i.store!, ok: !bad.has(i.store!), ...(bad.has(i.store!) ? { later: true } : {}) }];
      },
      remove: () => [],
    };
    const a = await enrolled(tempDir('dnbb-'), store);
    expect(got.map((x) => x.store)).toEqual(['/a', '/b', '/c']);
    expect(new Set(got.map((x) => x.certPem)).size).toBe(3);
    expect(a.state!.browserCertPem).toBe(got[0]!.certPem);
    expect(a.state!.browserPending).toEqual({ stores: ['/b'] });
    const days = async () =>
      (await h.db.one<{ c: { until: string; store?: string }[] }>(
        `SELECT browser_certs AS c FROM devices WHERE id = $1`,
        [a.state!.deviceId],
      ))!.c.map((x) => Math.round((Date.parse(x.until) - Date.now()) / 86_400_000));
    expect(await days()).toEqual([30, 30, 30]);
    bad.clear();
    expect(await a.syncBrowserCert()).toEqual([{ store: '/b', ok: true }]);
    expect(got).toHaveLength(4);
    expect(a.state!.browserPending).toBeUndefined();
    expect(a.state!.browserCertPem, 'still the first one').toBe(got[0]!.certPem);
    expect(await days(), 'only the earlier one of the same browser ends soon').toEqual([30, 7, 30, 30]);
    // All of them, when asked for. And DNB can't be reached: said for each, and no key stays behind.
    expect(await a.browserCert(true)).toHaveLength(3);
    const real = a.state!.url;
    a.state = { ...a.state!, url: 'http://127.0.0.1:9' };
    const before = got.length;
    const r = (await a.syncBrowserCert())!;
    expect(r.map((x) => [x.store, x.ok, x.later])).toEqual([
      ['/a', false, true],
      ['/b', false, true],
      ['/c', false, true],
    ]);
    expect(got).toHaveLength(before);
    expect(dropped).toHaveLength(1);
    expect(dropped[0]).toMatch(/^\/a key-\d+$/);
    a.state = { ...a.state!, url: real };
  });
  it('a computer that goes to another person takes the certificate from the first', async () => {
    const calls: string[] = [];
    const theirs = memoryKeys();
    const a = await enrolled(tempDir('dnbb-'), {
      makeKey: theirs.makeKey,
      install: (i) => {
        calls.push(`in ${i.sid}`);
        return [{ store: 't', ok: true }];
      },
      remove: (i) => {
        calls.push(`out ${i.sid}`);
        return [{ store: 't', ok: true }];
      },
    });
    await a.browserCert(true, 'S-1-ALICE');
    await a.browserCert(true, 'S-1-BOB');
    await a.browserCert(true, 'S-1-BOB');
    expect(calls.slice(1)).toEqual(['in S-1-ALICE', 'out S-1-ALICE', 'in S-1-BOB', 'in S-1-BOB']);
  });
  it('Linux: the databases of current browsers, and none that would hide another one', () => {
    const home = tempDir('home-');
    const add = (...p: string[]) => mkdirSync(join(home, ...p), { recursive: true });
    add('.config', 'mozilla', 'firefox', 'x.default');
    writeFileSync(join(home, '.config/mozilla/firefox/x.default/cert9.db'), '');
    // As in every real folder: files beside the profiles.
    for (const f of ['profiles.ini', 'installs.ini'])
      writeFileSync(join(home, '.config/mozilla/firefox', f), '[Profile0]\n');
    add('.config', 'mozilla', 'firefox', 'empty.profile');
    expect(nssDatabases(home)).toEqual([join(home, '.config/mozilla/firefox/x.default')]);
    add('.config', 'google-chrome');
    expect(nssDatabases(home)[0]).toBe(join(home, '.local/share/pki/nssdb'));
    add('.pki', 'nssdb');
    expect(nssDatabases(home)[0]).toBe(join(home, '.pki/nssdb'));
    expect(nssDatabases(home)).toHaveLength(2);
    add('.local', 'share', 'pki', 'nssdb');
    expect(nssDatabases(home)).toHaveLength(3);
  });
});
