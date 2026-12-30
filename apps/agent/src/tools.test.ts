/** The tools the agent runs, and what it reads from them: fixes of the review of 2026-12-24. */
import { expect, it, vi } from 'vitest';
import { webcrypto } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import * as x509 from '@peculiar/x509';
import { tempDir } from '../../../tests/helpers/tmp.ts';
import { collectFacts, systemTool, toolEnv, type Probe } from './collectors.ts';
import { defaultRunner, browserStores, type Runner } from './browserCert.ts';
x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const cert = async () => {
  const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
  const keys = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
  const c = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: '0a01',
    name: 'CN=d',
    notBefore: new Date(Date.now() - 1e4),
    notAfter: new Date(Date.now() + 1e7),
    keys,
    signingAlgorithm: ALG,
  });
  return {
    certPem: c.toString('pem'),
    keyPem: `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await webcrypto.subtle.exportKey('pkcs8', keys.privateKey)).toString('base64')}\n-----END PRIVATE KEY-----\n`,
  };
};

it('Windows: every tool the service runs is by full path, not whatever comes first in PATH', () => {
  for (const c of ['powershell', 'whoami', 'icacls', 'certutil', 'netsh', 'rundll32'])
    expect(systemTool(c, 'win32'), c).toMatch(/\\System32\\.+\.exe$/);
});
it('macOS: every tool root runs is by full path', () => {
  for (const c of ['security', 'dscacheutil', 'launchctl', 'sudo'])
    expect.soft(systemTool(c, 'darwin'), c).toMatch(/^\//);
});

it.skipIf(process.platform === 'win32')('as root without certutil: says which package to install', async () => {
  const home = tempDir('r4-home-');
  mkdirSync(join(home, '.pki/nssdb'), { recursive: true });
  const spy = vi.spyOn(process, 'getuid').mockReturnValue(0);
  try {
    // runuser exists; env inside it does not find certutil (nor here, where it may be installed: an empty PATH). Otherwise the same argv, minus becoming the user (we are that user).
    const run: Runner = (cmd, args) =>
      cmd === 'getent'
        ? { status: 0, stdout: `u:x:${process.geteuid!()}:${process.getgid!()}::${home}:/bin/sh\n`, stderr: '' }
        : cmd === 'runuser'
          ? defaultRunner(args[3]!, [`PATH=${home}`, ...args.slice(4)])
          : defaultRunner(cmd, args);
    expect(browserStores({ uid: process.geteuid!() }, { run, os: 'linux' })).toMatchObject({
      ok: false,
      detail: expect.stringMatching(/libnss3-tools/),
    });
  } finally {
    spy.mockRestore();
  }
});

it('nftables: accept policy and a last rule that drops everything', async () => {
  const nft =
    'table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tct state established,related accept\n\t\tiif "lo" accept\n\t\ttcp dport 22 accept\n\t\treject with icmpx admin-prohibited\n\t}\n}\n';
  const p: Probe = {
    run: async (c, a) =>
      c === 'nft'
        ? { ok: true, out: nft }
        : c === 'iptables'
          ? { ok: true, out: '-P INPUT ACCEPT\n' }
          : { ok: false, out: '' },
    read: () => null,
    list: () => [],
    exists: () => false,
    realpath: (x) => x,
  };
  expect((await collectFacts('linux', p)).firewallEnabled).toBe(true);
});
it('nftables: a last rule about one address only is no firewall', async () => {
  const nft =
    'table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tip saddr 203.0.113.9 drop\n\t}\n\tchain other {\n\t\tdrop\n\t}\n}\n';
  const p: Probe = {
    run: async (c, a) =>
      c === 'nft'
        ? { ok: true, out: nft }
        : c === 'iptables'
          ? { ok: true, out: '-P INPUT ACCEPT\n' }
          : { ok: false, out: String(a) },
    read: () => null,
    list: () => [],
    exists: () => false,
    realpath: (x) => x,
  };
  expect((await collectFacts('linux', p)).firewallEnabled).toBe(false);
});

it("Windows: PowerShell 7's module folders are not handed on to Windows PowerShell; everything else is", () => {
  const env = { Path: 'C:\\x', PSModulePath: 'C:\\Program Files\\PowerShell\\7\\Modules', SystemRoot: 'C:\\Windows' };
  expect(toolEnv(env, 'win32')).toEqual({ Path: 'C:\\x', SystemRoot: 'C:\\Windows' });
  expect(toolEnv({ PSMODULEPATH: 'x' }, 'win32')).toEqual({});
  expect(toolEnv(env, 'linux')).toBe(env);
});
