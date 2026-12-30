import { generateKeyPairSync, sign, verify, X509Certificate, type KeyObject } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { certify } from '../../../tests/helpers/certify.ts';
import { defaultRunner, type Runner } from './browserCert.ts';
import { enclaveKeyStore } from './enclaveKeyStore.ts';

const DATA = Buffer.from('a request');
/** What `osascript` does with these scripts, with real keys. */
const mac = (o: { broken?: string; spoil?: boolean; piece?: string } = {}) => {
  const keys = new Map<string, KeyObject>();
  const calls: { args: string[]; input?: string }[] = [];
  const run: Runner = (_cmd, args, input) => {
    calls.push({ args, input: input?.toString() });
    if (o.broken) return { status: 1, stdout: '', stderr: `${o.broken}\nmore` };
    if (input === undefined) {
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const piece = o.piece ?? Buffer.from(`piece ${keys.size}`).toString('base64');
      keys.set(piece, privateKey);
      const point = publicKey.export({ type: 'spki', format: 'der' }).subarray(-65);
      return { status: 0, stdout: `${point.toString('base64')} ${piece}\n`, stderr: '' };
    }
    const [piece, data] = input.toString().split(' ');
    const key = keys.get(piece!);
    if (!key) return { status: 1, stdout: '', stderr: 'execution error: Error: open' };
    const s = sign('sha256', o.spoil ? DATA : Buffer.from(data!, 'base64'), key);
    return { status: 0, stdout: `${s.toString('base64')}\n`, stderr: '' };
  };
  return { run, calls };
};

describe("macOS: the computer's own key in the Secure Enclave (the script is answered by a stand-in)", () => {
  it('a request that the control plane accepts, and signatures; its piece is never on a command line', async () => {
    const m = mac();
    const s = enclaveKeyStore(m.run, false);
    const { csr, ref } = await s.newKey('Ada, <mac>');
    expect(ref).toMatch(/^enclave:[A-Za-z0-9+/]+=*$/);
    expect(s.owns!(ref)).toBe(true);
    const cert = new X509Certificate(await certify(csr));
    expect(verify('sha256', DATA, cert.publicKey, s.sign(ref, DATA))).toBe(true);
    expect(s.tls(ref, '')).toBeUndefined();
    const piece = ref.slice('enclave:'.length);
    for (const c of m.calls) expect(c.args.join(' ')).not.toContain(piece);
    expect(m.calls[0]!.args.at(-2)).toContain('tkid: $(CHIP), private: dict({ perm: no })');
  });
  it("root's key belongs to the system, and is opened as such by whoever signs; a person's is theirs", async () => {
    for (const root of [true, false]) {
      const m = mac();
      const { ref } = await enclaveKeyStore(m.run, root).newKey('m');
      const later = enclaveKeyStore(m.run, !root);
      expect(later.owns!(ref)).toBe(true);
      later.sign(ref, DATA);
      expect(ref.startsWith('enclave-system:')).toBe(root);
      expect(m.calls.map((c) => c.args.at(-1))).toEqual(Array(3).fill(root ? 'system' : 'person'));
      expect(m.calls[0]!.args.at(-2)).toContain('u_SystemKeychainAlways');
    }
  });
  it('refused, a wrong signature, no piece, or a damaged one: an error, never a key', async () => {
    await expect(enclaveKeyStore(mac({ broken: 'execution error: make' }).run).newKey('m')).rejects.toThrow(
      /^the Secure Enclave refused: execution error: make$/,
    );
    await expect(enclaveKeyStore(mac({ spoil: true }).run).newKey('m')).rejects.toThrow(/does not fit/);
    await expect(enclaveKeyStore(mac({ piece: '' }).run).newKey('m')).rejects.toThrow();
    const m = mac();
    const s = enclaveKeyStore(m.run);
    for (const bad of ['enclave:', 'enclave:a b', "enclave:x'"])
      expect(() => s.sign(bad, DATA), bad).toThrow(/damaged/);
    expect(m.calls).toEqual([]);
    expect(() => s.sign('enclave:QUFBQQ==', DATA), 'of another Mac').toThrow(/refused/);
    expect(['cng:x', 'tpm2:x', '-----BEGIN PRIVATE KEY-----'].some((x) => s.owns!(x))).toBe(false);
  });
});

describe.skipIf(process.platform !== 'darwin')('macOS: a real Secure Enclave', () => {
  it('makes the key, signs with it in other processes, and a changed piece is worth nothing', async () => {
    const s = enclaveKeyStore(defaultRunner);
    const { csr, ref } = await s.newKey('mac');
    const cert = new X509Certificate(await certify(csr));
    for (let n = 0; n < 5; n++) {
      const data = Buffer.from(`request ${n}`);
      expect(verify('sha256', data, cert.publicKey, s.sign(ref, data))).toBe(true);
    }
    const piece = Buffer.from(ref.slice('enclave:'.length), 'base64');
    console.log(`note  the Secure Enclave made a key; its piece has ${piece.length} bytes`);
    piece.writeUInt8(piece.readUInt8(piece.length - 20) ^ 1, piece.length - 20);
    expect(() => s.sign(`enclave:${piece.toString('base64')}`, DATA)).toThrow(/refused/);
  }, 60_000);
});
