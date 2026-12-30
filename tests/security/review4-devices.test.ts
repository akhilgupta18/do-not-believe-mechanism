/**
 * Fourth security review — devices, posture, device identity and the device agent (DV-1 … DV-15).
 * Each test asserts the SECURE behaviour introduced by the fix.
 */
import { newCsr, signed } from '../helpers/deviceKey.ts';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { existsSync, lstatSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHmac, webcrypto } from 'node:crypto';
import * as x509 from '@peculiar/x509';
import { evaluatePosture, DEFAULT_POSTURE_PROFILE } from '@dnb/policy';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { collectFacts, type Probe } from '../../apps/agent/src/collectors.ts';
import { Client, codeForAgent, createHarness, enrollmentCode, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const HDR = 'x-client-cert';
const healthy = {
  osType: 'macos' as const,
  osVersion: '26.1',
  diskEncrypted: true,
  edrRunning: true,
  firewallEnabled: true,
  hostname: 'mbp',
  evidence: {},
};
const facts = { osType: 'macos', osVersion: '26.1', diskEncrypted: true, edrRunning: true, firewallEnabled: true };
const quiet = () => undefined;
const DAY = 86_400_000;

const csr = newCsr;
const userDevices = async (h: Harness, prefix: string) =>
  (await h.db.one<{ n: number }>(
    `SELECT count(*)::int AS n FROM devices d JOIN users u ON u.id = d.user_id WHERE u.email LIKE $1 AND d.deleted_at IS NULL`,
    [`${prefix}@%`],
  ))!.n;

/** safeClaimUrl lives in the CLI module, whose top level runs a command: import it with a harmless `status`. */
async function loadSafeClaimUrl() {
  const argv = process.argv;
  const log = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  process.argv = [argv[0]!, 'dnb-agent', 'status', '--state-dir', tempDir('dnbcli-')];
  try {
    return (await import('../../apps/agent/src/cli.ts')).safeClaimUrl;
  } finally {
    process.argv = argv;
    log.mockRestore();
  }
}

describe('review 4 — devices (no ingress mTLS)', () => {
  let h: Harness;
  let url = '';
  beforeAll(async () => {
    h = await createHarness();
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  });
  afterAll(async () => {
    await h?.close();
  });

  const enrollAgent = async (user: string, name: string) => {
    const c = new Client(h.app);
    await c.login(user);
    const agent = new DeviceAgent({ stateDir: tempDir('dnbr4-'), log: quiet, collect: async () => healthy });
    const e = await agent.enroll(url, await codeForAgent(agent, url, c), name);
    return { c, agent, deviceId: e.deviceId, claim: e.claimUrl!.split('#')[1]! };
  };

  it('DV-1: the 10-device limit is enforced when a code is redeemed, not only when it is issued', async () => {
    const bob = new Client(h.app);
    await bob.login('bob');
    const before = await userDevices(h, 'bob');
    const codes: { code: string; verifier: string }[] = [];
    for (let i = 0; i < 12 - before; i++) codes.push(await enrollmentCode(bob));
    const statuses: number[] = [];
    for (const [i, { code, verifier }] of codes.entries())
      statuses.push(
        (
          await h.app.inject({
            method: 'POST',
            url: '/api/device-agent/enroll',
            payload: { ...facts, code, verifier, name: `bob-${i}`, csr: await csr() },
          })
        ).statusCode,
      );
    expect(statuses.filter((s) => s === 201)).toHaveLength(10 - before);
    expect(statuses.filter((s) => s === 409)).toHaveLength(2);
    expect(await userDevices(h, 'bob')).toBe(10);
  });

  it('DV-2: an invalid CSR is refused before the code is spent and leaves no device behind', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    const { code, verifier } = await enrollmentCode(alice);
    const bad = '-----BEGIN CERTIFICATE REQUEST-----\n' + 'A'.repeat(120) + '\n-----END CERTIFICATE REQUEST-----';
    expect(
      (
        await h.app.inject({
          method: 'POST',
          url: '/api/device-agent/enroll',
          payload: { ...facts, code, verifier, name: 'dv2-orphan', csr: bad },
        })
      ).statusCode,
    ).toBe(400);
    expect((await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE name = 'dv2-orphan'`))!.n).toBe(
      0,
    );
    const ok = await h.app.inject({
      method: 'POST',
      url: '/api/device-agent/enroll',
      payload: { ...facts, code, verifier, name: 'dv2-good', csr: await csr() },
    });
    expect(ok.statusCode).toBe(201); // the same code still works
  });

  it('DV-2b (review 5): a refused enrollment (plan quota) neither spends the code nor leaves a device behind', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    const { code, verifier } = await enrollmentCode(alice);
    const T = 'tnt_demo0000000000000000000000000';
    const n = (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL`,
      [T],
    ))!.n;
    await h.db.query(`UPDATE tenants SET quotas = $2 WHERE id = $1`, [T, JSON.stringify({ maxDevices: n })]);
    try {
      const refused = await h.app.inject({
        method: 'POST',
        url: '/api/device-agent/enroll',
        payload: { ...facts, code, verifier, name: 'dv2b', csr: await csr() },
      });
      expect(refused.statusCode).toBe(403);
      expect(refused.json().error.code).toBe('QUOTA_EXCEEDED');
      expect((await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE name = 'dv2b'`))!.n).toBe(0);
      expect(
        (await h.db.one<{ used: boolean }>(
          `SELECT used_at IS NOT NULL AS used FROM device_enrollments WHERE code_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex')`,
          [code.replace('-', '')],
        ))!.used,
      ).toBe(false);
    } finally {
      await h.db.query(`UPDATE tenants SET quotas = '{}' WHERE id = $1`, [T]);
    }
    const ok = await h.app.inject({
      method: 'POST',
      url: '/api/device-agent/enroll',
      payload: { ...facts, code, verifier, name: 'dv2b', csr: await csr() },
    });
    expect(ok.statusCode).toBe(201); // the same code still works, and the device has its certificate
    expect(ok.json().certificate).toMatch(/BEGIN CERTIFICATE/);
    expect(
      (await h.db.one<{ fp: string | null }>(`SELECT cert_fingerprint AS fp FROM devices WHERE id = $1`, [
        ok.json().deviceId,
      ]))!.fp,
    ).toMatch(/^[0-9a-f]{64}$/);
  });

  it('DV-3: a device that stopped checking in is blocked (checkin_fresh is blocking)', () => {
    const r = evaluatePosture(
      {
        id: 'd',
        managed: true,
        osType: 'macos',
        osVersion: '26.1',
        diskEncrypted: true,
        edrRunning: true,
        firewallEnabled: true,
        lastCheckinAt: new Date(Date.now() - 2 * DAY).toISOString(),
      },
      DEFAULT_POSTURE_PROFILE,
    );
    expect(r.failed).toEqual(['checkin_fresh']);
    expect(r.status).toBe('blocked');
  });

  it('DV-4: revoking the certificate unbinds browsers and kills pending claim links', async () => {
    const d = await enrollAgent('alice', 'dv4');
    expect((await d.c.post('/api/portal/devices/claim', { token: d.claim })).status).toBe(200);
    const fresh = (await d.agent.claimLink()).claimUrl; // a pending link that must die too
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.post(`/api/devices/${d.deviceId}/revoke-certificate`)).status).toBe(200);
    expect((await d.c.get('/api/portal/me')).body.device).toBeNull();
    expect((await d.c.post('/api/portal/devices/claim', { token: fresh.split('#')[1] })).status).toBe(404);
    const row = await h.db.one<{ browser_token_hashes: string[]; token_hash: string | null }>(
      `SELECT browser_token_hashes, token_hash FROM devices WHERE id = $1`,
      [d.deviceId],
    );
    expect(row).toEqual({ browser_token_hashes: [], token_hash: null });
  });

  it('DV-5: an agent check-in cannot undo a vendor (EDR/MDM) "off" verdict', async () => {
    const d = await enrollAgent('alice', 'dv5');
    const admin = new Client(h.app);
    await admin.login('admin');
    const integ = (await admin.post('/api/integrations', { name: 'EDR+MDM', kind: 'generic' })).body;
    const body = JSON.stringify({
      events: [
        { type: 'edr.status', device: { id: d.deviceId }, edrRunning: false },
        { type: 'device.compliance', device: { id: d.deviceId }, managed: true, diskEncrypted: false },
      ],
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const r = await h.app.inject({
      method: 'POST',
      url: `/hooks/v1/signals/${integ.id}`,
      payload: body,
      headers: {
        'content-type': 'application/json',
        'x-dnb-timestamp': ts,
        'x-dnb-signature': 'v1=' + createHmac('sha256', integ.secret).update(`${ts}.${body}`).digest('hex'),
      },
    });
    expect(r.json().accepted).toBe(2);
    const c = await d.agent.checkin(); // the agent still says true
    expect(await h.db.one(`SELECT edr_running, disk_encrypted FROM devices WHERE id = $1`, [d.deviceId])).toEqual({
      edr_running: false,
      disk_encrypted: false,
    });
    expect(c.status).toBe('blocked');
  });

  it('DV-12: browsers are identified only by their own credential; browser registration is demo-only', async () => {
    const d = await enrollAgent('alice', 'dv12');
    const thief = new Client(h.app);
    await thief.login('alice');
    thief.cookies.set('dnb_device', d.agent.state!.token); // agent token copied into a browser cookie
    expect((await thief.get('/api/portal/me')).body.device).toBeNull();
    // Same app with demo mode switched off (the route reads the live config).
    (h.config as { demoMode: boolean }).demoMode = false;
    try {
      const r = await d.c.post('/api/portal/devices', { ...facts, name: 'browser' });
      expect(r.status).toBe(403);
      expect(r.body.error.code).toBe('FORBIDDEN');
    } finally {
      (h.config as { demoMode: boolean }).demoMode = true;
    }
  });

  it('DV-14: MDM osVersion must be a plain version (no "macOS 14.5 (23F79)")', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const integ = (await admin.post('/api/integrations', { name: 'MDM', kind: 'mdm' })).body;
    const body = JSON.stringify({
      events: [{ type: 'device.compliance', device: { id: 'dev_alice_mbp' }, osVersion: 'macOS 14.5 (23F79)' }],
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const r = await h.app.inject({
      method: 'POST',
      url: `/hooks/v1/signals/${integ.id}`,
      payload: body,
      headers: {
        'content-type': 'application/json',
        'x-dnb-timestamp': ts,
        'x-dnb-signature': 'v1=' + createHmac('sha256', integ.secret).update(`${ts}.${body}`).digest('hex'),
      },
    });
    expect(r.json().results[0].message).toContain('osVersion was ignored'); // the rest of the event counts
    expect(
      (await h.db.one<{ os_version: string }>(`SELECT os_version FROM devices WHERE id = 'dev_alice_mbp'`))!.os_version,
    ).toBe('26.1');
  });
});

describe('review 4 — devices (ingress mTLS)', () => {
  let h: Harness;
  let url = '';
  beforeAll(async () => {
    h = await createHarness({ clientCertHeader: HDR });
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  });
  afterAll(async () => {
    vi.useRealTimers();
    await h?.close();
  });

  const enroll = async (name: string) => {
    const alice = new Client(h.app);
    await alice.login('alice');
    const agent = new DeviceAgent({ stateDir: tempDir('dnbr4m-'), log: quiet, collect: async () => healthy });
    const e = await agent.enroll(url, await codeForAgent(agent, url, alice), name);
    return { agent, deviceId: e.deviceId };
  };
  const call = (agent: DeviceAgent, path: string, payload: object, certPem = agent.state!.certPem!) =>
    h.app.inject({
      method: 'POST',
      url: path,
      payload,
      headers: {
        ...signed({
          token: agent.state!.token,
          certPem,
          path,
          payload,
          keyPem: certPem === agent.state!.certPem ? agent.state!.keyPem : undefined,
        }),
        [HDR]: encodeURIComponent(certPem),
      },
    });

  it('DV-6: a renewal whose response was lost can be retried with the previous certificate; check-ins still need the current one', async () => {
    const { agent } = await enroll('dv6');
    expect((await call(agent, '/api/device-agent/certificate', { csr: await csr() })).statusCode).toBe(200); // response "lost"
    const chk = await call(agent, '/api/device-agent/checkin', facts);
    expect(chk.statusCode).toBe(401);
    expect(chk.json().error.details.reason).toBe('DEVICE_CERTIFICATE_REJECTED');
    const retry = await call(agent, '/api/device-agent/certificate', { csr: await csr() });
    expect(retry.statusCode).toBe(200);
    expect((await call(agent, '/api/device-agent/checkin', facts, retry.json().certificate)).statusCode).toBe(200);
  });

  it('DV-7: an expired certificate (≤ 90 days) can still renew, never check in; beyond 90 days it cannot', async () => {
    const { agent } = await enroll('dv7');
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(Date.now() + 31 * DAY);
      expect((await call(agent, '/api/device-agent/checkin', facts)).statusCode).toBe(401);
      vi.setSystemTime(Date.now() + 100 * DAY);
      expect((await call(agent, '/api/device-agent/certificate', { csr: await csr() })).statusCode).toBe(401);
      vi.setSystemTime(Date.now() - 69 * DAY); // ≈ 32 days after enrollment
      expect((await call(agent, '/api/device-agent/certificate', { csr: await csr() })).statusCode).toBe(200);
    } finally {
      vi.useRealTimers();
    }
  });

  it('DV-9: the agent keeps running on a rejected certificate and stops (revoked) only on a real revocation', async () => {
    const { agent, deviceId } = await enroll('dv9');
    // The control plane knows another certificate for it (a restored backup, say) → DEVICE_CERTIFICATE_REJECTED: retry, don't stop.
    await h.db.query(`UPDATE devices SET cert_fingerprint = 'another' WHERE id = $1`, [deviceId]);
    await agent.run(60_000);
    expect(agent.running).toBe(true);
    expect(agent.wasRevoked).toBe(false);
    agent.stop();
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.del(`/api/devices/${deviceId}`)).status).toBe(200);
    await agent.run(60_000);
    expect(agent.running).toBe(false);
    expect(agent.wasRevoked).toBe(true);
  });
});

describe('review 4 — device agent (unit)', () => {
  it('DV-8: claim links are opened only for the expected https URL on the control plane host', async () => {
    const safeClaimUrl = await loadSafeClaimUrl();
    const tok = 'dnbcl_' + 'A'.repeat(43);
    expect(safeClaimUrl(`https://access.example.com/portal/device/claim#${tok}`, 'https://access.example.com')).toBe(
      `https://access.example.com/portal/device/claim#${tok}`,
    );
    for (const bad of [
      `https://evil.example/portal/device/claim#${tok}`,
      `file:///etc/passwd#${tok}`,
      `http://access.example.com/portal/device/claim#${tok}`,
      `https://access.example.com/portal/device/claim#${tok}&calc`,
      `https://access.example.com/portal/device/claim?x=1#${tok}`,
      `https://u:p@access.example.com/portal/device/claim#${tok}`,
      `https://access.example.com/other#${tok}`,
    ])
      expect(safeClaimUrl(bad, 'https://access.example.com'), bad).toBeNull();
    // The console may have its own name (PUBLIC_URL and WEB_ORIGIN differ): the server says which, with the link.
    const onConsole = `https://console.example.com/portal/device/claim#${tok}`;
    expect(safeClaimUrl(onConsole, 'https://api.example.com')).toBeNull();
    expect(safeClaimUrl(onConsole, 'https://api.example.com', 'https://console.example.com')).toBe(onConsole);
    expect(
      safeClaimUrl(
        `https://evil.example/portal/device/claim#${tok}`,
        'https://api.example.com',
        'https://console.example.com',
      ),
    ).toBeNull();
    expect(safeClaimUrl(onConsole, 'https://api.example.com', 'not an address')).toBeNull();
  });

  it('DV-11: the state file is written fresh (0600), never through a planted symlink', async () => {
    const dir = tempDir('dnbr4s-');
    const victim = join(tempDir('dnbr4v-'), 'victim');
    writeFileSync(victim, 'untouched');
    symlinkSync(victim, join(dir, 'state.json.tmp'));
    const agent = new DeviceAgent({ stateDir: dir, log: quiet });
    agent.state = {
      url: 'https://x',
      deviceId: 'dev_x',
      token: 'dnbdev_secret',
      keyPem: 'k',
      enrolledAt: new Date().toISOString(),
    };
    (agent as unknown as { save(): void }).save();
    expect(readFileSync(victim, 'utf8')).toBe('untouched');
    expect(lstatSync(join(dir, 'state.json')).isSymbolicLink()).toBe(false);
    expect(statSync(join(dir, 'state.json')).mode & 0o777).toBe(0o600);
    expect(existsSync(join(dir, 'state.json.tmp'))).toBe(false);
  });

  it('DV-15: macOS EDR detection matches long executable names (full path, compared by basename)', async () => {
    const out: Record<string, string> = {
      ps: 'root /usr/sbin/cfprefsd\nroot /Library/Application Support/CrowdStrike/Falcon/com.crowdstrike.falcon.Agent\n',
      sw_vers: '15.1\n',
      fdesetup: 'FileVault is On.\n',
      '/usr/libexec/ApplicationFirewall/socketfilterfw': 'Firewall is enabled. (State = 1)\n',
      ioreg: '',
    };
    const probe: Probe = {
      run: async (cmd) => ({ ok: true, out: out[cmd] ?? '' }),
      read: () => null,
      list: () => [],
      exists: () => false,
      realpath: () => null,
    };
    const f = await collectFacts('darwin', probe);
    expect(f.edrRunning).toBe(true);
  });

  it('DV-15b: Windows firewall state is read locale-independently (Get-NetFirewallProfile)', async () => {
    const probe: Probe = {
      run: async (cmd, args) => ({
        ok: true,
        out:
          cmd === 'powershell.exe' && args.join(' ').includes('Get-NetFirewallProfile')
            ? 'True,True,True\n'
            : cmd === 'netsh'
              ? 'Status  EIN\n'
              : '',
      }),
      read: () => null,
      list: () => [],
      exists: () => false,
      realpath: () => null,
    };
    expect((await collectFacts('win32', probe)).firewallEnabled).toBe(true);
  });

  it('the Windows test script says its result itself: GitHub otherwise takes the exit code of the last program it ran', () => {
    const ps1 = readFileSync(join(__dirname, '../windows/install.ps1'), 'utf8').trimEnd();
    expect(ps1).toMatch(/if \(\$script:failures\) \{[^}]*exit 1 \}/);
    expect(ps1.split('\n').at(-1)).toBe('exit 0');
  });

  it('DV-10 / DV-13 (static): the Windows installer secures the state directory before enrolling; Helm restricts who reaches the API pods', () => {
    const ps1 = readFileSync(join(__dirname, '../../apps/agent/packaging/install-windows.ps1'), 'utf8');
    // A folder that isn't private already is set aside, never taken over; the new one is private from its first moment; checked before anything is written.
    const at = [
      'if (-not (Test-Private $root)) {',
      'Rename-Item -LiteralPath $root',
      "'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'",
      '-or -not (Test-Private $root)) { throw',
      '& $AgentPath enroll ',
    ].map((x) => ps1.indexOf(x));
    expect(at[0]).toBeGreaterThan(-1);
    expect(at).toEqual([...at].sort((a, b) => a - b));
    const tpl = readFileSync(join(__dirname, '../../infra/helm/dnb-platform/templates/deployment.yaml'), 'utf8');
    expect(tpl).toMatch(/kind: NetworkPolicy/);
    expect(readFileSync(join(__dirname, '../../infra/helm/dnb-platform/values.yaml'), 'utf8')).toMatch(
      /networkPolicy:\n\s+enabled: true/,
    );
  });
});
