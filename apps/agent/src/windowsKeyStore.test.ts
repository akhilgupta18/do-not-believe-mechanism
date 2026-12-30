import { generateKeyPairSync, sign, verify, X509Certificate, type KeyObject } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { certify } from '../../../tests/helpers/certify.ts';
import { defaultRunner, type Runner } from './browserCert.ts';
import { windowsKeyStore } from './windowsKeyStore.ts';

/** What Windows does with these scripts, with real keys. `broken`: says no, as a computer without a chip does. */
const windows = (o: { broken?: string; spoil?: boolean } = {}) => {
  const keys = new Map<string, KeyObject>();
  const scripts: string[] = [];
  const run: Runner = (cmd, args) => {
    const script = args.at(-1)!;
    scripts.push(script);
    if (cmd !== 'powershell' || o.broken) return { status: 1, stdout: '', stderr: `${o.broken}\nat line 7` };
    const name = /'(DoNotBelieve-device-[^']+)'/.exec(script)![1]!;
    const out = (b: Buffer) => ({ status: 0, stdout: `${b.toString('base64')}\r\n`, stderr: '' });
    if (script.includes('::Create(')) {
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      keys.set(name, privateKey);
      const point = publicKey.export({ type: 'spki', format: 'der' }).subarray(-64);
      return out(Buffer.concat([Buffer.from('4543533120000000', 'hex'), point]));
    }
    const key = keys.get(name);
    if (!key) return { status: 1, stdout: '', stderr: 'Keyset does not exist' };
    if (script.includes('.Delete()')) {
      keys.delete(name);
      return out(Buffer.alloc(0));
    }
    const data = Buffer.from(/FromBase64String\('([^']+)'\)/.exec(script)![1]!, 'base64');
    const s = sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' });
    if (o.spoil) s.writeUInt8(s.readUInt8(40) ^ 1, 40);
    return out(s);
  };
  return { run, keys, scripts };
};
const DATA = Buffer.from('a request');

describe("Windows: the computer's own key (PowerShell is answered by a stand-in)", () => {
  it.each([true, false])(
    'only its name comes back, with a request the control plane accepts (chip: %s)',
    async (chip) => {
      const w = windows();
      const s = windowsKeyStore(chip, w.run);
      const { csr, ref } = await s.newKey("O'Neill, <laptop>");
      expect(ref).toMatch(
        chip ? /^cng:DoNotBelieve-device-tpm-[0-9a-f]{24}$/ : /^cng:DoNotBelieve-device-[0-9a-f]{24}$/,
      );
      const cert = new X509Certificate(await certify(csr));
      // Many: a number in a signature may start with zeros, or need one in front.
      for (let n = 0; n < 300; n++) {
        const data = Buffer.from(`request ${n}`);
        expect(verify('sha256', data, cert.publicKey, s.sign(ref, data))).toBe(true);
      }
      expect(s.tls(ref, '')).toBeUndefined();
      const made = w.scripts[0]!;
      expect(made).toContain(
        chip ? "'Microsoft Platform Crypto Provider'" : "'Microsoft Software Key Storage Provider'",
      );
      expect(made).toContain('CngExportPolicies]::None');
      expect(made).toContain("'D:P(A;;FA;;;SY)(A;;FA;;;BA)'");
      expect(made).toContain('CngKeyCreationOptions]::MachineKey');
      for (const later of w.scripts.slice(1)) expect(later).toContain('CngKeyOpenOptions]::MachineKey');
      s.drop!(ref);
      expect(w.keys.size).toBe(0);
      expect(() => s.sign(ref, DATA)).toThrow(/Keyset does not exist/);
    },
  );
  it('each store knows its own, and a name that is none of ours never gets into a script', () => {
    const w = windows();
    const [chip, soft] = [windowsKeyStore(true, w.run), windowsKeyStore(false, w.run)];
    const of = (ref: string) => [chip.owns!(ref), soft.owns!(ref)];
    expect(of('cng:DoNotBelieve-device-tpm-0123')).toEqual([true, false]);
    expect(of('cng:DoNotBelieve-device-0123')).toEqual([false, true]);
    for (const other of ['-----BEGIN PRIVATE KEY-----', 'tpm2:x.y', 'enclave:AAAA', ''])
      expect(of(other), other).toEqual([false, false]);
    for (const bad of ["cng:x'); Remove-Item C:\\", 'cng:', 'cng:DoNotBelieve-device-0123', 'cng:SomebodyElsesKey']) {
      expect(() => soft.sign(bad, DATA), bad).toThrow(/damaged/);
      expect(() => soft.drop!(bad), bad).toThrow(/damaged/);
    }
    expect(w.scripts).toEqual([]);
  });
  it('a refusal is said in one line; a wrong signature is not used, and that key goes again', async () => {
    const none = windows({
      broken: 'The device that is required by this cryptographic provider is not ready for use.',
    });
    await expect(windowsKeyStore(true, none.run).newKey('pc')).rejects.toThrow(
      /^the security chip \(TPM\) refused: The device .* not ready for use\.$/,
    );
    const wrong = windows({ spoil: true });
    await expect(windowsKeyStore(false, wrong.run).newKey('pc')).rejects.toThrow(/does not fit/);
    expect(wrong.keys.size).toBe(0);
  });
});

/** The runner is an administrator, as whoever enrolls a computer. */
describe.skipIf(process.platform !== 'win32')("Windows: a real key of the computer's", () => {
  const s = windowsKeyStore(false, defaultRunner);
  const ps = (script: string) => defaultRunner('powershell', ['-NoProfile', '-NonInteractive', '-Command', script]);
  const open = (ref: string) =>
    `$k = [Security.Cryptography.CngKey]::Open('${ref.slice(4)}', (New-Object Security.Cryptography.CngProvider('Microsoft Software Key Storage Provider')), [Security.Cryptography.CngKeyOpenOptions]::MachineKey)`;
  it('signs, belongs to the computer, never comes out, and only SYSTEM and administrators may use it', async () => {
    const { csr, ref } = await s.newKey('pc');
    try {
      const cert = new X509Certificate(await certify(csr));
      expect(verify('sha256', DATA, cert.publicKey, s.sign(ref, DATA))).toBe(true);
      for (const format of ['EccPrivateBlob', 'Pkcs8PrivateBlob']) {
        const r = ps(
          `${open(ref)}; try { $null = $k.Export([Security.Cryptography.CngKeyBlobFormat]::${format}); 'out' } catch { 'refused' }`,
        );
        expect(r.stdout.trim(), format).toBe('refused');
      }
      const acl = ps(
        `${open(ref)}; $d = New-Object Security.AccessControl.RawSecurityDescriptor($k.GetProperty('Security Descr', [Enum]::ToObject([Security.Cryptography.CngPropertyOptions], 4)).GetValue(), 0); ($d.DiscretionaryAcl | ForEach-Object { $_.SecurityIdentifier.Value } | Sort-Object) -join ' '; $k.IsMachineKey`,
      );
      expect(acl.stdout.trim().split(/\s+/), acl.stderr).toEqual(['S-1-5-18', 'S-1-5-32-544', 'True']);
    } finally {
      s.drop!(ref);
    }
    expect(() => s.sign(ref, DATA)).toThrow(/refused/);
  }, 120_000);
  it('in the chip, if there is one; otherwise it says so', async () => {
    const chip = windowsKeyStore(true, defaultRunner);
    const made = await chip.newKey('pc').catch((e: Error) => e.message);
    console.log(`note  the security chip: ${typeof made === 'string' ? made : 'made a key'}`);
    if (typeof made === 'string') return expect(made).toMatch(/^the security chip \(TPM\) refused: ./);
    const cert = new X509Certificate(await certify(made.csr));
    expect(verify('sha256', DATA, cert.publicKey, chip.sign(made.ref, DATA))).toBe(true);
    chip.drop!(made.ref);
  }, 120_000);
});
