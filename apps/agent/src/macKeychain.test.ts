import { certify } from '../../../tests/helpers/certify.ts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  defaultRunner,
  dropBrowserKey,
  installBrowserCert,
  makeBrowserKey,
  removeBrowserCert,
  type Runner,
} from './browserCert.ts';
import { dropMacKey, makeMacKey } from './macKeychain.ts';

const KEYCHAIN = '/Users/a/Library/Keychains/login.keychain-db';
const sha1 = (pem: string) => new X509Certificate(pem).fingerprint.replaceAll(':', '');

describe('macOS: a key made by the keychain (the script is answered by a stand-in)', () => {
  /** What `osascript` does with these arguments, with a real key. */
  const mac = (
    spoil: (point: Buffer, sig: Buffer) => string = (p, s) => `${p.toString('base64')} ${s.toString('base64')}`,
  ) => {
    const calls: string[][] = [];
    const run: Runner = (cmd, args) => {
      calls.push([cmd, ...args]);
      const [, , , text, , , before, after] = args;
      if (cmd !== 'osascript' || !text!.includes('SecKeyCreateRandomKey(dict'))
        return { status: 0, stdout: '', stderr: '' };
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const point = publicKey.export({ type: 'spki', format: 'der' }).subarray(-65);
      const signed = Buffer.concat([Buffer.from(before!, 'base64'), point, Buffer.from(after!, 'base64')]);
      return { status: 0, stdout: `${spoil(point, sign('sha256', signed, privateKey))}\n`, stderr: '' };
    };
    return { calls, run };
  };
  it('gives a request that the control plane accepts, and never the key', async () => {
    const { calls, run } = mac();
    const made = makeMacKey(run, KEYCHAIN, ['/Applications/Safari.app']) as { csr: string; keyName: string };
    expect(made.keyName).toMatch(/^DoNotBelieve-[0-9a-f]{24}$/);
    expect(new X509Certificate(await certify(made.csr)).publicKey.asymmetricKeyDetails).toMatchObject({
      namedCurve: 'prime256v1',
    });
    expect(calls).toHaveLength(1);
    const script = calls[0]![4]!;
    // What these names do is tried on a real keychain below. Where macOS honours them: beside the private key's own settings, not among them.
    expect(script).toMatch(/extr: no, acls: access\[0\],\s+private: dict\(\{ perm: yes, labl: \$\(label\) \}\)/);
    expect(script).toContain('SecKeychainSetUserInteractionAllowed(false)');
    // kSecKeyAlgorithmECDSASignatureMessageX962SHA256, letter for letter (Security, SecKeyAdaptors.m).
    expect(script).toContain("'algid:sign:ECDSA:message-X962:SHA256'");
    expect(calls[0]!.slice(5, 7)).toEqual([KEYCHAIN, made.keyName]);
    expect(calls[0]!.at(-1)).toBe('/Applications/Safari.app');
  });
  it('a wrong signature or key is not used, and the key goes again; an error is passed on', () => {
    for (const spoil of [
      (p: Buffer, s: Buffer) =>
        `${p.toString('base64')} ${Buffer.concat([s.subarray(0, -1), Buffer.from([s.at(-1)! ^ 1])]).toString('base64')}`,
      (_p: Buffer, s: Buffer) => `${Buffer.alloc(65, 4).toString('base64')} ${s.toString('base64')}`,
    ]) {
      const { calls, run } = mac(spoil);
      expect(makeMacKey(run, KEYCHAIN, [])).toEqual({ problem: expect.stringMatching(/signature is not right/) });
      expect(calls).toHaveLength(2);
      expect(calls[1]!.slice(5)).toEqual([KEYCHAIN, calls[0]![6]]);
    }
    for (const spoil of [() => '', () => 'x', (p: Buffer) => p.toString('base64')])
      expect(makeMacKey(mac(spoil).run, KEYCHAIN, [])).toHaveProperty('problem');
    const locked: Runner = () => ({
      status: 1,
      stdout: '',
      stderr: 'execution error: Error: Error: make -25308 (-2700)\n',
    });
    expect(makeMacKey(locked, KEYCHAIN, [])).toEqual({ problem: expect.stringContaining('-25308') });
    expect(makeBrowserKey({}, { run: locked, os: 'darwin' })).toMatchObject({ ok: false, later: true });
  });
  it('only keys of ours are deleted', () => {
    const { calls, run } = mac();
    for (const name of ['', 'login', 'DoNotBelieve-', "DoNotBelieve-'; x"]) dropMacKey(run, KEYCHAIN, name);
    dropBrowserKey({ keyName: `DoNotBelieve-${'a1'.repeat(12)}` }, { run, os: 'win32' });
    expect(calls).toEqual([]);
    dropBrowserKey({ keyName: `DoNotBelieve-${'a1'.repeat(12)}` }, { run, os: 'darwin', keychain: KEYCHAIN });
    expect(calls).toHaveLength(1);
  });
});

const hasClang = process.platform === 'darwin' && !spawnSync('clang', ['--version']).error;
/** A keychain of its own: nothing of the person who runs the tests is touched. Not called "login": macOS treats that one specially. */
describe.skipIf(process.platform !== 'darwin')('macOS: a real keychain', () => {
  const work = mkdtempSync(join(tmpdir(), 'dnb-kc-'));
  const keychain = join(work, 'test.keychain-db');
  const security = (...args: string[]) => {
    const r = spawnSync('/usr/bin/security', args, { encoding: 'utf8', timeout: 20_000 });
    return { ...r, said: `exit ${r.status}: ${r.stdout}${r.stderr}` };
  };
  const o = { os: 'darwin', keychain };
  beforeAll(() => {
    for (const what of ['create-keychain', 'unlock-keychain']) {
      const r = security(what, '-p', 'test', keychain);
      expect(r.status, `${what}: ${r.said}`).toBe(0);
    }
  });
  afterAll(() => {
    security('delete-keychain', keychain);
    rmSync(work, { recursive: true, force: true });
  });
  const there = () => security('find-identity', keychain).stdout;
  const keys = () => (security('dump-keychain', keychain).stdout.match(/"DoNotBelieve-[0-9a-f]{24}"/g) ?? []).length;
  const fresh = async () => {
    const made = makeBrowserKey({}, o);
    expect(made, JSON.stringify(made)).toHaveProperty('csr');
    const { csr, keyName } = made as { csr: string; keyName: string };
    return { keyName, certPem: await certify(csr) };
  };
  it('makes the key, pairs it with its certificate, replaces the previous one, and gives both back up', async () => {
    const one = await fresh();
    const commands: string[] = [];
    const run: Runner = (cmd, args, input) => {
      commands.push([cmd, ...args].join(' '));
      return defaultRunner(cmd, args, input);
    };
    expect(installBrowserCert({ ...one, deviceId: 'd' }, { ...o, run })).toEqual([{ store: keychain, ok: true }]);
    expect(there()).toContain(sha1(one.certPem));
    expect(installBrowserCert({ ...one, deviceId: 'd' }, o)[0]!.ok, 'again').toBe(true);
    const two = await fresh();
    expect(installBrowserCert({ ...two, deviceId: 'd', previousCertPem: one.certPem }, o)[0]).toMatchObject({
      ok: true,
    });
    expect(there()).toContain(sha1(two.certPem));
    expect(there()).not.toContain(sha1(one.certPem));
    expect(keys(), 'the earlier key is gone, too').toBe(1);
    expect(removeBrowserCert({ deviceId: 'd', certPem: two.certPem }, o)[0]!.ok).toBe(true);
    expect(there()).not.toContain(sha1(two.certPem));
    expect(keys()).toBe(0);
  }, 90_000);
  it('the key never comes out, not even for the one who made it', async () => {
    const c = await fresh();
    expect(installBrowserCert({ ...c, deviceId: 'd' }, o)[0]!.ok).toBe(true);
    for (const [format, type] of [
      ['pkcs12', 'identities'],
      ['openssl', 'privKeys'],
      ['pkcs8', 'privKeys'],
    ] as const) {
      const out = join(work, `${format}.out`);
      const r = security('export', '-k', keychain, '-t', type, '-f', format, '-P', 'out', '-o', out);
      console.log(`note  export as ${format}: ${r.said.trim().slice(0, 200)}`);
      expect(readdirSync(work).includes(`${format}.out`) && r.status === 0, format).toBe(false);
    }
    removeBrowserCert({ deviceId: 'd', certPem: c.certPem }, o);
  }, 90_000);
  it('a certificate for another key is not taken, and the key without one goes', async () => {
    const c = await fresh();
    const { csr } = (() => {
      const k = makeBrowserKey({}, o) as { csr: string; keyName: string };
      dropBrowserKey(k, o);
      return k;
    })();
    expect(installBrowserCert({ keyName: c.keyName, certPem: await certify(csr), deviceId: 'd' }, o)[0]).toMatchObject({
      ok: false,
      later: true,
    });
    expect(keys()).toBe(0);
  }, 90_000);
  describe.skipIf(!hasClang)('who may use the key, asked and tried by a program of its own', () => {
    const program = join(work, 'outsider');
    const other = join(work, 'listed');
    const ask = (file: string, ...args: string[]) => {
      const r = spawnSync(file, [args[0]!, keychain, ...args.slice(1)], { encoding: 'utf8', timeout: 20_000 });
      return `${r.stdout}${r.stderr}`.trim() || `no answer (${r.status} ${r.signal})`;
    };
    beforeAll(() => {
      const source = join(import.meta.dirname, '../../../tests/macos/outsider.c');
      for (const [out, mark] of [
        [program, '1'],
        [other, '2'],
      ] as const) {
        const args = [
          '-Wno-deprecated-declarations',
          `-DMARK=${mark}`,
          '-framework',
          'Security',
          '-framework',
          'CoreFoundation',
        ];
        const r = spawnSync('clang', [...args, '-o', out, source], { encoding: 'utf8' });
        expect(r.status, r.stderr).toBe(0);
      }
      // It can sign at all: with a key that it made itself.
      expect(ask(program, 'make', 'outsiders-own')).toBe('made');
      expect(ask(program, 'sign', 'outsiders-own')).toBe('signed');
    });
    it("Apple's own names are the ones that the script uses", () => {
      expect(ask(program, 'names')).toBe('access=acls extractable=extr permanent=perm keychain=u_Keychain label=labl');
    });
    it('exactly the programs that were named may sign; nobody else can, and no list means "everybody"', () => {
      const app = '/System/Applications/Calculator.app';
      const made = makeMacKey(defaultRunner, keychain, [app, other]) as { keyName: string };
      expect(made, JSON.stringify(made)).toHaveProperty('keyName');
      try {
        const lists = ask(program, 'who', made.keyName).split('\n');
        console.log(`note  who may use the key: ${lists.join(' | ')}`);
        const signers = lists.filter((l) => l.startsWith('sign: '));
        expect(signers.length).toBeGreaterThan(0);
        for (const l of signers) expect(l).toBe(`sign: /usr/bin/osascript ${app} ${other}`);
        expect(lists.join('\n'), 'a list that lets everybody in').not.toMatch(/^(sign|decrypt|export): \(everybody\)/m);
        const refused = ask(program, 'sign', made.keyName);
        console.log(`note  a program that is not on the list: ${refused}`);
        expect(refused).toMatch(/^refused -?\d+/);
        // On the list, but not signed by Apple, as browsers are: whether macOS then asks the person once (docs/guides/devices.md).
        console.log(`note  a program that is on the list: ${ask(other, 'sign', made.keyName)}`);
      } finally {
        dropMacKey(defaultRunner, keychain, made.keyName);
      }
      expect(ask(program, 'sign', made.keyName)).toMatch(/^no such key/);
    }, 90_000);
  });
  it('locked: nobody is asked, and it is tried again later', () => {
    security('lock-keychain', keychain);
    const t = Date.now();
    expect(makeBrowserKey({}, o)).toMatchObject({ ok: false, later: true });
    expect(Date.now() - t).toBeLessThan(20_000);
    expect(security('unlock-keychain', '-p', 'test', keychain).status).toBe(0);
  }, 90_000);
});
