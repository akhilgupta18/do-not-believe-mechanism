/** A device whose key is in the TPM: it proves the key with a signature for each request, with and without an ingress that asks for certificates. */
import { execFileSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import * as x509 from '@peculiar/x509';
import { createHash, webcrypto, X509Certificate } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { tpmKeyStore } from '../../apps/agent/src/tpmKeyStore.ts';
import { DeviceAgent, joined } from '../../apps/agent/src/agent.ts';
import { fakeTpm, softwareTpm } from '../helpers/fakeTpm.ts';
import { newCsr } from '../helpers/deviceKey.ts';
import { memoryKeys } from '../helpers/certify.ts';
import { Client, codeForAgent, createHarness, enrollmentCode, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

const facts = async () => ({
  osType: 'macos' as const,
  osVersion: '26.1',
  diskEncrypted: true,
  edrRunning: true,
  firewallEnabled: true,
  hostname: 'box',
  evidence: {},
});
const reasonOf = async (p: Promise<unknown>) =>
  p.then(
    () => 'accepted',
    (e: { reason?: string }) => e.reason ?? String(e),
  );

describe.each([
  ['on one server (nothing asks for certificates)', undefined],
  ['behind an ingress that asks for certificates', 'x-client-cert'],
])('%s', (_name, header) => {
  let h: Harness;
  let url = '';
  const { store, tpm } = fakeTpm();
  let agent: DeviceAgent;
  const dir = tempDir('dnb-tpm-dev-');
  /** The request as the agent makes it, and what an attacker could change about it. */
  const seen: Record<string, string>[] = [];
  beforeAll(async () => {
    h = await createHarness(header ? { clientCertHeader: header } : {});
    h.app.server.on('request', (q) => {
      seen.push(q.headers as Record<string, string>);
    });
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
    h.app.deps.config.publicUrl = url;
    agent = new DeviceAgent({ stateDir: dir, collect: facts, tpm: store, log: () => undefined });
    const c = new Client(h.app);
    await c.login('carol');
    await agent.enroll(url, await codeForAgent(agent, url, c), 'box', { tpm: true, browserCert: false });
    await h.db.query(`UPDATE devices SET managed = true WHERE id = $1`, [agent.state!.deviceId]);
  });
  afterAll(async () => {
    await h?.close();
  });
  const row = () =>
    h.db.one<Record<string, unknown>>(
      `SELECT key_store, cert_fingerprint, cert_last_seen_at, cert_proved_at FROM devices WHERE id = $1`,
      [agent.state!.deviceId],
    );
  const send = (headers: Record<string, string>, path = '/api/device-agent/claim-link') =>
    h.app.inject({ method: 'POST', url: path, payload: {}, headers: { host: new URL(url).host, ...headers } });
  const last = () => {
    const { authorization, dpop, 'x-dnb-device-cert': cert } = seen.at(-1)!;
    return { authorization: authorization!, dpop: dpop!, 'x-dnb-device-cert': cert! };
  };

  it('checks in; the key is not in the state, and the console knows where it is', async () => {
    expect(await agent.checkin()).toMatchObject({ status: 'healthy', failed: [] });
    expect(JSON.stringify(agent.state)).not.toContain('PRIVATE KEY');
    const r = await row();
    expect(r).toMatchObject({ key_store: 'tpm' });
    expect(r!.cert_last_seen_at).toBeTruthy();
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.get(`/api/devices/${agent.state!.deviceId}`)).body.key_store).toBe('tpm');
  });
  it('a copy of the token, of the certificate, or of a whole request opens nothing', async () => {
    await agent.claimLink();
    const all = last();
    const code = async (x: Record<string, string>, path?: string) => {
      const r = await send(x, path);
      return r.statusCode === 401 ? r.json().error.details.reason : r.statusCode;
    };
    expect(await code({ authorization: all.authorization })).toBe('DEVICE_CERTIFICATE_REQUIRED');
    expect(await code({ authorization: all.authorization, 'x-dnb-device-cert': all['x-dnb-device-cert'] })).toBe(
      'DEVICE_CERTIFICATE_REQUIRED',
    );
    expect(await code(all), 'used before').toBe('DEVICE_CERTIFICATE_REJECTED');
    const other = fakeTpm();
    const thief = new DeviceAgent({
      stateDir: tempDir('dnb-tpm-thief-'),
      collect: facts,
      tpm: other.store,
      log: () => undefined,
    });
    const { ref } = await other.store.newKey('x');
    thief.state = { ...agent.state!, keyPem: ref };
    expect(await reasonOf(thief.claimLink()), 'another key').toBe('DEVICE_CERTIFICATE_REJECTED');
    expect(await reasonOf(agent.claimLink())).toBe('accepted');
  });
  it('a signature for one address is not good for another, and a refused one was not used up', async () => {
    const { deviceId } = agent.state!;
    const fp = (await row())!.cert_fingerprint;
    await h.db.query(`UPDATE devices SET cert_fingerprint = 'x' WHERE id = $1`, [deviceId]);
    expect(await reasonOf(agent.claimLink())).toBe('DEVICE_CERTIFICATE_REJECTED');
    const kept = last();
    await h.db.query(`UPDATE devices SET cert_fingerprint = $2 WHERE id = $1`, [deviceId, fp]);
    expect((await send(kept, '/api/device-agent/checkin')).statusCode).toBe(401);
    expect((await send(kept)).statusCode).toBe(200);
    expect((await send(kept)).statusCode).toBe(401);
  });
  it('renews with a new key in the chip; if the answer was lost, the one before still renews', async () => {
    const before = agent.state!;
    expect(await agent.renewIfDue(Date.now(), true)).toBe(true);
    expect(agent.state!.keyPem).not.toBe(before.keyPem);
    expect(agent.state!.keyPem).toMatch(/^tpm2:/);
    const lost = new DeviceAgent({
      stateDir: tempDir('dnb-tpm-lost-'),
      collect: facts,
      tpm: store,
      log: () => undefined,
    });
    lost.state = before;
    expect(await reasonOf(lost.checkin()), 'not for anything else').toBe('DEVICE_CERTIFICATE_REJECTED');
    expect(await lost.renewIfDue(Date.now(), true)).toBe(true);
    expect((await lost.checkin()).status).toBe('healthy');
    expect(await reasonOf(agent.checkin())).toBe('DEVICE_CERTIFICATE_REJECTED');
    agent.state = lost.state;
    (agent as unknown as { save: () => void }).save();
    expect((await agent.checkin()).status).toBe('healthy');
  });
  it('the chip refuses: nothing is sent, the agent says why, and goes on when it works again', async () => {
    tpm.broken = true;
    const n = seen.length;
    await expect(agent.checkin()).rejects.toThrow(/integrity check failed/);
    expect(seen).toHaveLength(n);
    tpm.broken = false;
    expect((await agent.checkin()).status).toBe('healthy');
  });
  it('browsers get a key of their own: the one in the chip stays there', async () => {
    const got: { keyName: string; certPem: string }[] = [];
    const theirs = memoryKeys();
    const a = new DeviceAgent({
      stateDir: tempDir('dnb-tpm-b-'),
      tpm: store,
      log: () => undefined,
      browserStore: {
        makeKey: theirs.makeKey,
        install: (i) => {
          got.push(i);
          return [{ store: 'x', ok: true }];
        },
        remove: () => [],
      },
    });
    a.state = { ...agent.state!, browserCertOff: undefined };
    expect(await a.browserCert(true)).toEqual([{ store: 'x', ok: true }]);
    expect(theirs.keys.has(got[0]!.keyName)).toBe(true);
    expect(got[0]!.certPem).not.toBe(agent.state!.certPem);
  });
});

it("enrolling without a certificate request, or with a key that can't sign, is refused before the code is used up", async () => {
  const h = await createHarness();
  try {
    const c = new Client(h.app);
    await c.login('alice');
    const { code, verifier } = await enrollmentCode(c);
    const go = (csr?: string) =>
      h.app.inject({
        method: 'POST',
        url: '/api/device-agent/enroll',
        payload: {
          code,
          verifier,
          name: 'x',
          csr,
          osType: 'linux',
          osVersion: '1',
          diskEncrypted: true,
          edrRunning: true,
          firewallEnabled: true,
        },
      });
    const none = await go();
    expect(none.statusCode).toBe(400);
    expect(none.body).toMatch(/Update the device agent/);
    const alg = { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' };
    const other = (
      await x509.Pkcs10CertificateRequestGenerator.create({
        name: 'CN=x',
        keys: (await webcrypto.subtle.generateKey(alg, true, ['sign', 'verify'])) as CryptoKeyPair,
        signingAlgorithm: alg,
      })
    ).toString('pem');
    const r = await go(other);
    expect(r.statusCode).toBe(400);
    expect(r.body).toMatch(/P-256/);
    expect((await go(await newCsr())).statusCode).toBe(201);
  } finally {
    await h.close();
  }
});
describe('an ordinary key in a file', () => {
  let h: Harness;
  let url = '';
  let agent: DeviceAgent;
  beforeAll(async () => {
    h = await createHarness();
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
    const c = new Client(h.app);
    await c.login('carol');
    agent = new DeviceAgent({ stateDir: tempDir('dnb-file-'), collect: facts, log: () => undefined });
    await agent.enroll(url, await codeForAgent(agent, url, c), 'box');
  });
  afterAll(async () => {
    await h?.close();
  });
  // The demo's made-up computers have no key; a real installation knows none like that.
  const really = async (f: () => Promise<void>) => {
    h.app.deps.config.demoMode = false;
    try {
      await f();
    } finally {
      h.app.deps.config.demoMode = true;
    }
  };
  it('has to be proved just the same: a copied token alone is worth nothing', () =>
    really(async () => {
      expect((await agent.checkin()).status).toBeTruthy();
      const thief = (headers: Record<string, string>) =>
        h.app.inject({
          method: 'POST',
          url: '/api/device-agent/claim-link',
          payload: {},
          headers: { authorization: `Bearer ${agent.state!.token}`, ...headers },
        });
      for (const x of [
        {},
        { 'x-client-cert': encodeURIComponent(agent.state!.certPem!) },
        { 'x-dnb-device-cert': encodeURIComponent(agent.state!.certPem!) },
        { dpop: 'x.y.z' },
      ]) {
        const r = await thief(x as Record<string, string>);
        expect([r.statusCode, r.json().error.details.reason]).toEqual([401, 'DEVICE_CERTIFICATE_REQUIRED']);
      }
      await h.db.query(`UPDATE devices SET cert_fingerprint = NULL WHERE id = $1`, [agent.state!.deviceId]);
      expect((await thief({})).statusCode, 'nor for a device without a certificate').toBe(401);
      await h.db.query(`UPDATE devices SET cert_fingerprint = $2 WHERE id = $1`, [
        agent.state!.deviceId,
        new X509Certificate(agent.state!.certPem!).fingerprint256.replaceAll(':', '').toLowerCase(),
      ]);
      expect(await reasonOf(agent.checkin())).toBe('accepted');
    }));
  it.each([
    ['three hours behind', -3],
    ['three hours ahead', 3],
  ])('a computer whose clock is %s gets in all the same: it takes the time from the answer', async (_n, hours) => {
    const dir = tempDir('dnb-clock-');
    const o = { stateDir: dir, collect: facts, log: () => undefined, clock: () => Date.now() + hours * 3_600_000 };
    const c = new Client(h.app);
    await c.login('alice');
    const refusals = async () =>
      (
        await h.db.query(
          `SELECT 1 FROM audit_events WHERE action = 'device.certificate_rejected' AND reason LIKE '%too old or from the future%'`,
        )
      ).length;
    const a = new DeviceAgent(o);
    await a.enroll(url, await codeForAgent(a, url, c), 'box');
    const n = await refusals();
    expect(await reasonOf(a.checkin())).toBe('accepted');
    expect(await refusals(), 'it knew from enrolling').toBe(n);
    const restarted = new DeviceAgent(o);
    expect(await reasonOf(restarted.checkin())).toBe('accepted');
    expect(await refusals(), 'refused once, then right').toBe(n + 1);
    expect(await restarted.renewIfDue(Date.now(), true)).toBe(true);
    expect(await refusals()).toBe(n + 1);
  });
});
it('signatures are 64 bytes, whatever their numbers begin with', () => {
  const der = (r: string, s: string) =>
    Buffer.from(
      `30${((r.length + s.length) / 2 + 4).toString(16)}02${(r.length / 2).toString(16).padStart(2, '0')}${r}02${(s.length / 2).toString(16).padStart(2, '0')}${s}`,
      'hex',
    );
  expect(joined(der(`00${'ff'.repeat(32)}`, '01')).toString('hex')).toBe(`${'ff'.repeat(32)}${'00'.repeat(31)}01`);
  expect(joined(der('7f'.repeat(32), '11'.repeat(31))).toString('hex')).toBe(`${'7f'.repeat(32)}00${'11'.repeat(31)}`);
});
it('the service checks in before it fills the browser stores with a renewed certificate, and remembers that it still has to', async () => {
  const h = await createHarness();
  try {
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
    const did: string[] = [];
    const c = new Client(h.app);
    await c.login('carol');
    const dir = tempDir('dnb-order-');
    const options = {
      stateDir: dir,
      collect: facts,
      log: (_l: string, m: string) => {
        did.push(m);
      },
    };
    const store = {
      makeKey: memoryKeys().makeKey,
      install: () => {
        did.push(`stores: ${a.state!.browserPending ? 'still to do' : 'nothing to do'}`);
        return [{ store: 'x', ok: true }];
      },
      remove: () => [],
    };
    const a: DeviceAgent = new DeviceAgent({ ...options, browserStore: store });
    await a.enroll(url, await codeForAgent(a, url, c), 'box', { tpm: false });
    const first = a.state!.certPem!;
    a.state = { ...a.state!, certNotAfter: new Date(Date.now() + 60_000).toISOString() };
    (a as unknown as { save: () => void }).save();
    did.length = 0;
    try {
      await a.run(60_000);
    } finally {
      a.stop();
    }
    expect(did).toEqual([
      'certificate renewed (new key)',
      'checked in',
      'stores: still to do',
      'device certificate installed for browsers',
    ]);
    expect(a.state!.certPem).not.toBe(first);
    expect(a.state!.browserPending).toBeUndefined();
  } finally {
    await h.close();
  }
});
it.skipIf(!process.env.DNB_AGENT_TPM)(
  'with the commands of a real chip: enroll, check in, renew, and a restart in between',
  async () => {
    const h = await createHarness();
    try {
      await h.app.listen({ port: 0, host: '127.0.0.1' });
      const url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
      h.app.deps.config.publicUrl = url;
      const c = new Client(h.app);
      await c.login('carol');
      const o = { stateDir: tempDir('dnb-chip-'), collect: facts, tpm: tpmKeyStore(softwareTpm), log: () => undefined };
      const a = new DeviceAgent(o);
      await a.enroll(url, await codeForAgent(a, url, c), 'box', { tpm: true, browserCert: false });
      await h.db.query(`UPDATE devices SET managed = true WHERE id = $1`, [a.state!.deviceId]);
      expect((await a.checkin()).status).toBe('healthy');
      const later = new DeviceAgent(o);
      expect(await later.renewIfDue(Date.now(), true)).toBe(true);
      expect((await later.checkin()).status).toBe('healthy');
      expect(later.state!.keyPem).not.toBe(a.state!.keyPem);
    } finally {
      await h.close();
    }
  },
  60_000,
);
it.each([
  ['a file', '-----BEGIN PRIVATE KEY-----SECRETKEY', undefined],
  ['the TPM chip', 'tpm2:SECRETKEY.x', 'tpm'],
])('dnb-agent status says that the key is in %s, and prints no secret', (where, keyPem, keyStore) => {
  const dir = tempDir('dnb-status-');
  writeFileSync(
    join(dir, 'state.json'),
    JSON.stringify({
      url: 'https://ada:SECRETPASS@access.example.com/x',
      deviceId: 'dev_1',
      token: 'dnbdev_SECRETTOKEN',
      keyPem,
      keyStore,
      enrolledAt: 'x',
    }),
  );
  const out = execFileSync(
    process.execPath,
    ['--import', 'tsx', 'apps/agent/src/cli.ts', 'status', '--state-dir', dir],
    { encoding: 'utf8' },
  );
  expect(JSON.parse(out)).toMatchObject({
    enrolled: true,
    url: 'https://access.example.com',
    deviceId: 'dev_1',
    keyIsIn: where,
  });
  expect(out).not.toMatch(/SECRET/);
});
describe('the chip without being asked', () => {
  const enroll = async (o: { header?: string; hasTpm?: boolean; refuses?: boolean; tpm?: boolean }) => {
    const h = await createHarness(o.header ? { clientCertHeader: o.header } : {});
    try {
      await h.app.listen({ port: 0, host: '127.0.0.1' });
      const url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
      const { store } = fakeTpm();
      const logs: string[] = [];
      const c = new Client(h.app);
      await c.login('carol');
      const a = new DeviceAgent({
        stateDir: tempDir('dnb-auto-'),
        collect: facts,
        hasTpm: () => o.hasTpm ?? true,
        tpm: o.refuses
          ? { ...store, newKey: () => Promise.reject(new Error('the TPM refused (tpm2_create): locked')) }
          : store,
        log: (_l, m) => {
          logs.push(m);
        },
      });
      const r = await a.enroll(url, await codeForAgent(a, url, c), 'box', { tpm: o.tpm });
      expect(await reasonOf(a.checkin())).toBe('accepted');
      return {
        tpm: r.tpm,
        inState: a.state!.keyStore,
        stored: (await h.db.one<{ k: string }>(`SELECT key_store AS k FROM devices WHERE id = $1`, [r.deviceId]))!.k,
        browsers: !a.state!.browserCertOff,
        logs,
      };
    } finally {
      await h.close();
    }
  };
  it('is used where there is one; a chip that refuses costs nobody the enrollment', async () => {
    expect(await enroll({})).toMatchObject({ tpm: true, inState: 'tpm', stored: 'tpm', browsers: true });
    expect(await enroll({ hasTpm: false })).toMatchObject({ tpm: false, stored: 'file', browsers: true });
    const r = await enroll({ refuses: true });
    expect(r).toMatchObject({ tpm: false, inState: undefined, stored: 'file', browsers: true });
    expect(r.logs).toContain("this computer has a TPM, but it can't be used: the device key is kept in a file");
    await expect(enroll({ refuses: true, tpm: true }), 'asked for: no silent file').rejects.toThrow(/locked/);
  });
  it('also where browsers show a certificate, but not against --no-tpm', async () => {
    expect(await enroll({ header: 'x-client-cert' })).toMatchObject({ tpm: true, stored: 'tpm', browsers: true });
    expect(await enroll({ tpm: false })).toMatchObject({ tpm: false, stored: 'file' });
    expect(await enroll({ header: 'x-client-cert', tpm: true })).toMatchObject({ tpm: true, stored: 'tpm' });
  });
});

describe('Windows and macOS: the chip, else the system, else a file', () => {
  /** A store that keeps its keys itself, as Windows does. */
  const keeper = (kind: 'tpm' | 'windows' | 'secure-enclave', works = true) => {
    const { store } = fakeTpm();
    const keys = new Set<string>();
    const mine = (ref: string) => `${kind}:${ref}`;
    return {
      keys,
      store: {
        ...store,
        kind,
        owns: (ref: string) => ref.startsWith(`${kind}:`),
        newKey: async (cn: string) => {
          if (!works) throw new Error(`no ${kind} here`);
          const k = await store.newKey(cn);
          keys.add(mine(k.ref));
          return { csr: k.csr, ref: mine(k.ref) };
        },
        sign: (ref: string, data: Buffer) => {
          if (!keys.has(ref)) throw new Error('the key is gone');
          return store.sign(ref.slice(kind.length + 1), data);
        },
        drop: (ref: string) => {
          keys.delete(ref);
        },
      },
    };
  };
  let h: Harness;
  let url = '';
  let c: Client;
  beforeAll(async () => {
    h = await createHarness();
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    url = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
    c = new Client(h.app);
    await c.login('carol');
  });
  afterAll(() => h?.close());
  // Nobody may have more than ten devices.
  afterEach(() => h.db.query(`UPDATE devices SET deleted_at = now() WHERE deleted_at IS NULL`));
  const start = (stores: ReturnType<typeof keeper>[], dir = tempDir('dnb-stores-')) => {
    const logs: string[] = [];
    const a = new DeviceAgent({
      stateDir: dir,
      collect: facts,
      stores: stores.map((x) => x.store),
      log: (_l, m) => {
        logs.push(m);
      },
    });
    const enroll = async (tpm?: boolean) => a.enroll(url, await codeForAgent(a, url, c), 'box', { tpm });
    return { a, logs, enroll, dir };
  };
  const stored = async (id: string) =>
    (await h.db.one<{ k: string }>(`SELECT key_store AS k FROM devices WHERE id = $1`, [id]))!.k;

  it.each([
    ['the chip', true, undefined, 'tpm'],
    ['no chip: the system', false, undefined, 'windows'],
    ['a chip, but --no-tpm: the system', true, false, 'windows'],
  ] as const)('%s', async (_name, works, asked, where) => {
    const [chip, system] = [keeper('tpm', works), keeper('windows')];
    const { a, enroll, logs } = start([chip, system]);
    const r = await enroll(asked);
    expect([r.keyIsIn, a.state!.keyStore, await stored(r.deviceId)]).toEqual([where, where, where]);
    expect([chip.keys.size, system.keys.size]).toEqual(where === 'tpm' ? [1, 0] : [0, 1]);
    expect(JSON.stringify(a.state)).not.toContain('PRIVATE KEY');
    expect(await reasonOf(a.checkin())).toBe('accepted');
    expect(logs.some((l) => l.includes('kept in a file'))).toBe(false);
  });
  it('asked for the chip: there or not at all. Nothing works: a file, and that is said', async () => {
    const [chip, system] = [keeper('tpm', false), keeper('windows')];
    await expect(start([chip, system]).enroll(true)).rejects.toThrow('no tpm here');
    await expect(start([system]).enroll(true)).rejects.toThrow(/no security chip/);
    expect(system.keys.size).toBe(0);
    const mac = start([keeper('secure-enclave', false)]);
    const r = await mac.enroll();
    expect([r.keyIsIn, await stored(r.deviceId)]).toEqual(['file', 'file']);
    expect(mac.logs).toContain(
      "this computer has a Secure Enclave, but it can't be used: the device key is kept in a file",
    );
    expect(await reasonOf(mac.a.checkin())).toBe('accepted');
    const pc = start([keeper('tpm', false), keeper('windows', false)]);
    expect((await pc.enroll()).keyIsIn).toBe('file');
    expect(pc.logs).toContain('neither a security chip nor Windows could keep the device key: it is kept in a file');
  });
  it('never more than one key: after a renewal, a refused one, no answer, and enrolling again', async () => {
    const mac = keeper('secure-enclave');
    const { a, enroll, dir } = start([mac]);
    await enroll();
    const first = a.state!.keyPem;
    expect(await a.renewIfDue(undefined, true)).toBe(true);
    const second = a.state!.keyPem;
    expect(second).not.toBe(first);
    expect([...mac.keys]).toEqual([second]);
    expect(await reasonOf(a.checkin())).toBe('accepted');

    a.state!.url = 'http://127.0.0.1:9';
    writeFileSync(join(dir, 'state.json'), JSON.stringify(a.state));
    for (let n = 0; n < 3; n++) await expect(a.renewIfDue(undefined, true)).rejects.toThrow();
    expect([...mac.keys], 'offline').toEqual([second]);

    await expect(a.enroll(url, 'WRONG-CODE', 'box', {}).then(() => undefined)).rejects.toThrow();
    expect([...mac.keys], 'not enrolled').toEqual([second]);
    await enroll();
    expect([...mac.keys], 'enrolled again').toEqual([a.state!.keyPem]);
    expect(a.state!.keyPem).not.toBe(second);
    expect(await reasonOf(a.checkin())).toBe('accepted');
  });
  it('a key that the system lost: an error that is said, and enrolling again helps', async () => {
    const mac = keeper('secure-enclave');
    const { a, enroll } = start([mac]);
    await enroll();
    mac.keys.clear();
    await expect(a.checkin()).rejects.toThrow('the key is gone');
    await enroll();
    expect(await reasonOf(a.checkin())).toBe('accepted');
  });
  it('one certificate for all browsers ends the earlier ones of each; without that word, only its own', async () => {
    const { a, enroll } = start([keeper('secure-enclave')]);
    await enroll();
    const s = a.state!;
    const ask = async (body: object) => {
      const csr = await newCsr();
      const post = (a as unknown as { post: (...x: unknown[]) => Promise<{ certificate: string }> }).post.bind(a);
      await post(url, '/api/device-agent/browser-certificate', { csr, ...body }, s.token, {
        csr: createHash('sha256').update(csr).digest('hex'),
      });
      const row = await h.db.one<{ b: { store?: string; until: string }[] }>(
        `SELECT browser_certs AS b FROM devices WHERE id = $1`,
        [s.deviceId],
      );
      return row!.b.map((x) => [x.store![0], Date.parse(x.until) > Date.now() + 8 * 86_400_000]);
    };
    await ask({ store: 'a'.repeat(16) });
    expect(await ask({ store: 'b'.repeat(16) })).toEqual([
      ['b', true],
      ['a', true],
    ]);
    expect(await ask({ store: 'c'.repeat(16), only: true })).toEqual([
      ['c', true],
      ['b', false],
      ['a', false],
    ]);
  });
});
