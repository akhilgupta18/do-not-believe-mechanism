import * as x509 from '@peculiar/x509';
import { webcrypto } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { getCa, verifyPresented } from '../../apps/api/src/services/deviceCa.ts';
import { LocalKeyProvider } from '../../apps/api/src/services/keys.ts';
import { createHarness, type Harness } from '../helpers/harness.ts';

/** What must stay true of the cryptography, whoever changes it next. The details of each part have tests of their own. */
const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(() => h?.close());

describe('secrets in the database (AES-256-GCM)', () => {
  const keys = () => h.app.deps.keys;
  const flip = (part: string, at = 0) => {
    const b = Buffer.from(part, 'base64url');
    b.writeUInt8(b.readUInt8(at) ^ 1, at);
    return b.toString('base64url');
  };
  it('never the same nonce twice, 96 random bits each; the same text never looks the same', async () => {
    const all = await Promise.all(Array.from({ length: 3000 }, () => keys().encrypt(T, 'app.sign_in', 'same')));
    const nonces = all.map((s) => s.split('.').at(-3)!);
    expect(new Set(nonces).size).toBe(all.length);
    for (const n of nonces) expect(Buffer.from(n, 'base64url')).toHaveLength(12);
    // Random, not counted: each byte takes many values.
    for (let i = 0; i < 12; i++)
      expect(new Set(nonces.map((n) => Buffer.from(n, 'base64url')[i])).size).toBeGreaterThan(200);
    expect(new Set(all).size).toBe(all.length);
  });
  it('anything changed, cut off or given to another purpose: nothing comes out, and the error says nothing of it', async () => {
    const secret = 'the-key-to-the-server';
    const sealed = await keys().encrypt(T, 'app.sign_in', secret);
    const [ct, tag, iv] = sealed.split('.').reverse() as [string, string, string];
    const head = sealed.slice(0, -`${iv}.${tag}.${ct}`.length);
    const of = (i: string, t: string, c: string) => `${head}${i}.${t}.${c}`;
    expect(await keys().decrypt(T, 'app.sign_in', of(iv, tag, ct))).toBe(secret);
    const short = (n: number) => Buffer.from(tag, 'base64url').subarray(0, n).toString('base64url');
    for (const [what, bad] of Object.entries({
      nonce: of(flip(iv), tag, ct),
      tag: of(iv, flip(tag, 15), ct),
      text: of(iv, tag, flip(ct)),
      'a tag of 4 bytes': of(iv, short(4), ct),
      'a tag of 12 bytes': of(iv, short(12), ct),
      'no tag': of(iv, '', ct),
      'no nonce': of('', tag, ct),
      'less text': of(iv, tag, ct.slice(0, -4)),
      'no text': of(iv, tag, ''),
    })) {
      const e = await keys()
        .decrypt(T, 'app.sign_in', bad)
        .then(
          (x) => `opened: ${x}`,
          (x: Error) => `refused ${x.message}`,
        );
      expect(e, what).toMatch(/^refused/);
      expect(e, what).not.toContain(secret);
    }
    await expect(keys().decrypt(T, 'device_ca.key', sealed)).rejects.toThrow();
  });
  it('a master key that is not the right one opens nothing, and is not in the error', async () => {
    const [a, b] = [Buffer.alloc(32, 7), Buffer.alloc(32, 8)];
    const { wrapped, kekId } = await new LocalKeyProvider(a).wrap(Buffer.alloc(32, 1), T);
    await expect(new LocalKeyProvider(a).unwrap(wrapped, kekId, 'another organization')).rejects.toThrow();
    const e = await new LocalKeyProvider(b).unwrap(wrapped, kekId, T).then(
      () => '',
      (x: Error) => x.message,
    );
    expect(e).toMatch(/not configured/);
    for (const k of [a, b]) for (const as of ['hex', 'base64'] as const) expect(e).not.toContain(k.toString(as));
  });
});

describe('certificates of devices, browsers and connectors', () => {
  const ALG = { name: 'ECDSA', namedCurve: 'P-256' };
  /** One from our own authority, as it should be or not. */
  const issue = async (o: { hash?: string; usages?: string[] | null; days?: number; signer?: CryptoKey } = {}) => {
    const ca = await getCa(h.db, h.app.deps.keys, T);
    const mine = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
    const end = Date.now() + (o.days ?? 1) * 86_400_000;
    return x509.X509CertificateGenerator.create({
      serialNumber: '01ff',
      subject: 'CN=dev_x',
      issuer: ca.cert.subject,
      notBefore: new Date(end - 30 * 86_400_000),
      notAfter: new Date(end),
      publicKey: mine.publicKey,
      signingKey: o.signer ?? ca.key,
      signingAlgorithm: { name: 'ECDSA', hash: o.hash ?? 'SHA-256' },
      extensions:
        o.usages === null ? [] : [new x509.ExtendedKeyUsageExtension(o.usages ?? ['1.3.6.1.5.5.7.3.2'], false)],
    });
  };
  const taken = async (c: x509.X509Certificate) => !!(await verifyPresented(h.db, h.app.deps.keys, T, c));
  it('only what our authority signed with SHA-256, for clients, and that is still valid', async () => {
    expect(await taken(await issue())).toBe(true);
    expect(await taken(await issue({ hash: 'SHA-1' })), 'SHA-1').toBe(false);
    expect(await taken(await issue({ usages: ['1.3.6.1.5.5.7.3.1'] })), 'for servers').toBe(false);
    expect(await taken(await issue({ usages: null })), 'for nothing in particular').toBe(false);
    expect(await taken(await issue({ days: -1 })), 'expired').toBe(false);
    expect(await taken(await issue({ days: 40 })), 'not valid yet').toBe(false);
    const other = (await webcrypto.subtle.generateKey(ALG, true, ['sign', 'verify'])) as CryptoKeyPair;
    expect(await taken(await issue({ signer: other.privateKey })), 'another authority of the same name').toBe(false);
    expect(await taken((await getCa(h.db, h.app.deps.keys, T)).cert), 'the authority itself').toBe(false);
  });
});

describe('the code that is delivered', () => {
  const files = ['apps', 'packages'].flatMap((top) =>
    readdirSync(top, { recursive: true, encoding: 'utf8' })
      .filter((f) => /\.(ts|tsx|mjs|go)$/.test(f) && !/node_modules|dist\/|\.test\.|_test\.go|testdata/.test(f))
      .map((f) => join(top, f)),
  );
  const code = new Map(
    files.map((f) => [
      f,
      readFileSync(f, 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|\s)\/\/.*$/gm, ''),
    ]),
  );
  const having = (r: RegExp) =>
    [...code]
      .filter(([, c]) => r.test(c))
      .map(([f]) => f)
      .sort();
  it('SHA-1 only where a protocol asks for it, and never MD5, DES, RC4 or a mode without protection', () => {
    expect(files.length).toBeGreaterThan(200);
    expect(having(/['"`]sha-?1['"`]/i)).toEqual(
      [
        'apps/api/src/lib/crypto.ts', // authenticator codes (RFC 6238)
        ...having(/258EAFA5-E914-47DA-95CA-C5AB0DC85B11/), // the handshake of WebSockets (RFC 6455)
      ].sort(),
    );
    expect(having(/['"`](md5|des-|des3|rc4|rc2|bf-)/i)).toEqual([]);
    expect(having(/aes-(128|192|256)-(cbc|ecb|ctr)/i)).toEqual([]);
    expect(having(/createCipher\(|createDecipher\(/)).toEqual([]);
  });
  it('random numbers that matter come from the system; checking certificates is never switched off', () => {
    // Which copy of DNB gets a request: nothing rests on it. In the console: names for parts of a page.
    expect(having(/Math\.random\(/).filter((f) => !f.startsWith('apps/web/'))).toEqual(['apps/api/src/app.ts']);
    expect(having(/rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify:\s*true/)).toEqual([]);
  });
  it('nothing logs a private key or a password by name', () => {
    // Without what is only text: a message may speak of passwords.
    const bare = (c: string) => c.replace(/'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"/g, "''");
    const logs =
      /\b(?:log|console)\.(?:info|warn|error|log|debug)\([^;]*\b(?:keyPem|privateKey|password|secretAccessKey|signingKey)\b/;
    expect(logs.test(bare(`log.info({ a: 'x', password }, 'signed in');`)), 'the rule finds one').toBe(true);
    expect([...code].filter(([, c]) => logs.test(bare(c))).map(([f]) => f)).toEqual([]);
  });
});
