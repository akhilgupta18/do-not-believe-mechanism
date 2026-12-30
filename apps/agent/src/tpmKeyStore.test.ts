import { createPublicKey, verify, webcrypto } from 'node:crypto';
import { readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as x509 from '@peculiar/x509';
import { describe, expect, it } from 'vitest';
import { softwareTpm as run } from '../../../tests/helpers/fakeTpm.ts';
import { tpmKeyStore, tpmProblem } from './tpmKeyStore.ts';

x509.cryptoProvider.set(webcrypto as unknown as Crypto);
const folders = () => readdirSync(tmpdir()).filter((f) => f.startsWith('dnb-tpm-'));

describe.skipIf(!process.env.DNB_AGENT_TPM)('a key in a (software) TPM', () => {
  it('is made in the chip, signs its own request and any data, many times, and leaves no files', async () => {
    const before = folders();
    const s = tpmKeyStore(run);
    const { csr, ref } = await s.newKey('Ada, <laptop>');
    expect(s.owns!(ref)).toBe(true);
    expect(s.tls(ref, '')).toBeUndefined();
    const parsed = new x509.Pkcs10CertificateRequest(csr);
    expect(await parsed.verify()).toBe(true);
    expect(parsed.subjectName.getField('CN')).toEqual(['Ada, <laptop>']);
    const pub = createPublicKey({ key: Buffer.from(parsed.publicKey.rawData), format: 'der', type: 'spki' });
    expect(pub.asymmetricKeyDetails).toEqual({ namedCurve: 'prime256v1' });
    for (let i = 0; i < 5; i++) {
      const data = Buffer.from(`request ${i}`);
      expect(verify('sha256', data, pub, s.sign(ref, data)), `${i}`).toBe(true);
    }
    expect((await s.newKey('x')).ref).not.toBe(ref);
    expect(folders()).toEqual(before);
  }, 60_000);
  it('a changed or foreign key is refused by the chip', async () => {
    const s = tpmKeyStore(run);
    const { ref } = await s.newKey('x');
    const [pub, priv] = ref.split('.') as [string, string];
    const b = Buffer.from(priv, 'base64');
    b[b.length - 5]! ^= 1;
    expect(() => s.sign(`${pub}.${b.toString('base64')}`, Buffer.from('x'))).toThrow(/the TPM refused \(tpm2_load\)/);
  }, 60_000);
});
describe('without a chip', () => {
  it('says what is missing', async () => {
    await expect(
      tpmKeyStore(() => ({
        status: null,
        stderr: '',
        error: Object.assign(new Error('x'), { code: 'ENOENT' }),
      })).newKey('x'),
    ).rejects.toThrow(/install the package tpm2-tools/);
    await expect(tpmKeyStore(() => ({ status: 1, stderr: 'ERROR: no access\nmore' })).newKey('x')).rejects.toThrow(
      'the TPM refused (tpm2_createprimary): ERROR: no access',
    );
    expect(() => tpmKeyStore(() => ({ status: 0, stderr: '' })).sign('tpm2:', Buffer.from('x'))).toThrow(/damaged/);
    expect(tpmProblem('win32')).toMatch(/not supported on this system/);
    expect(tpmProblem('linux', () => true)).toBeUndefined();
    if (!process.env.DNB_AGENT_TPM) expect(tpmProblem('linux', () => false)).toMatch(/no TPM 2.0/);
  });
});
