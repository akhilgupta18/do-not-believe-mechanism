import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DpopError, PROOF_MAX_AGE_S, PROOF_MAX_AHEAD_S, targetOf, verifyProof } from './dpop.ts';

const b64 = (v: string | Buffer) => Buffer.from(v).toString('base64url');
const NOW = Date.parse('2026-12-14T12:00:00Z');
const TOKEN = 'dnba_secret';
const URL_ = 'https://tickets.apps.example.com/api/tickets';
const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const ed = generateKeyPairSync('ed25519');
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
type Keys = { publicKey: KeyObject; privateKey: KeyObject };
const sig = (alg: string, k: KeyObject, d: Buffer) =>
  alg === 'EdDSA'
    ? sign(null, d, k)
    : alg === 'PS256'
      ? sign('sha256', d, { key: k, padding: 6, saltLength: 32 })
      : alg === 'RS256'
        ? sign('sha256', d, k)
        : sign('sha256', d, { key: k, dsaEncoding: 'ieee-p1363' });
const claims = {
  jti: 'abcdefgh-1',
  htm: 'GET',
  htu: URL_,
  iat: NOW / 1000,
  ath: createHash('sha256').update(TOKEN).digest('base64url'),
};
const proof = (o: { alg?: string; keys?: Keys; head?: object; body?: object; jwk?: object } = {}) => {
  const alg = o.alg ?? 'ES256';
  const k = o.keys ?? ec;
  const t = `${b64(JSON.stringify({ typ: 'dpop+jwt', alg, jwk: o.jwk ?? k.publicKey.export({ format: 'jwk' }), ...o.head }))}.${b64(JSON.stringify({ ...claims, ...o.body }))}`;
  return `${t}.${b64(sig(alg, k.privateKey, Buffer.from(t)))}`;
};
const check = (p: string, o: object = {}) =>
  verifyProof(p, { method: 'GET', urls: [URL_], token: TOKEN, now: NOW, ...o });

describe('DPoP proofs', () => {
  it.each([
    ['ES256', ec],
    ['EdDSA', ed],
    ['RS256', rsa],
    ['PS256', rsa],
  ] as [string, Keys][])('%s: a correct one is accepted', (alg, keys) => {
    expect(check(proof({ alg, keys }))).toEqual({ jkt: expect.stringMatching(/^[\w-]{43}$/), jti: 'abcdefgh-1' });
  });
  it('the thumbprint is the one from RFC 7638 and does not depend on how the key is written', () => {
    // RFC 7638 §3.1, with the key's order and extra members changed.
    const n =
      '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw';
    const bad = `${b64(JSON.stringify({ typ: 'dpop+jwt', alg: 'RS256', jwk: { n, e: 'AQAB', kty: 'RSA', kid: 'x' } }))}.${b64('{}')}.${b64('x')}`;
    expect(() => check(bad)).toThrow(/signature/);
    const { x, y, crv, kty } = ec.publicKey.export({ format: 'jwk' }) as Record<string, string>;
    const same = check(proof()).jkt;
    expect(check(proof({ jwk: { y, kid: 'mine', x, crv, kty, use: 'sig' } })).jkt).toBe(same);
    expect(same).toBe(createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url'));
  });
  it.each<[string, () => string, RegExp]>([
    ['nothing', () => '', /exactly one/],
    ['two headers', () => `${proof()}, ${proof()}`, /exactly one/],
    ['not JSON', () => 'a.b.c', /can't be read/],
    ['far too long', () => `${'a'.repeat(9000)}.b.c`, /exactly one/],
    ['another kind of JWT', () => proof({ head: { typ: 'JWT' } }), /typ/],
    ['alg none', () => proof({ head: { alg: 'none' } }), /Sign the DPoP proof with/],
    [
      'a shared key (HS256)',
      () => proof({ head: { alg: 'HS256', jwk: { kty: 'oct', k: 'x' } } }),
      /Sign the DPoP proof with/,
    ],
    ['a key for another algorithm', () => proof({ head: { alg: 'RS256' } }), /doesn't fit RS256/],
    ['a private key inside', () => proof({ jwk: ec.privateKey.export({ format: 'jwk' }) }), /contains a private key/],
    ['no key', () => proof({ jwk: [] }), /no public key/],
    ['kty "constructor"', () => proof({ jwk: { kty: 'constructor' } }), /doesn't fit/],
    [
      'a point that is not on the curve',
      () => proof({ jwk: { kty: 'EC', crv: 'P-256', x: b64(Buffer.alloc(32, 1)), y: b64(Buffer.alloc(32, 2)) } }),
      /not valid/,
    ],
    ['another curve', () => proof({ keys: generateKeyPairSync('ec', { namedCurve: 'P-384' }) }), /P-256/],
    [
      'a short RSA key',
      () => proof({ alg: 'RS256', keys: rsa, jwk: { kty: 'RSA', n: b64(Buffer.alloc(128, 0xc3)), e: 'AQAB' } }),
      /2048/,
    ],
    [
      'an RSA key that is slow to check',
      () => {
        const { n } = rsa.publicKey.export({ format: 'jwk' }) as { n: string };
        return proof({ alg: 'RS256', keys: rsa, jwk: { kty: 'RSA', n, e: n.slice(0, -2) } });
      },
      /usual exponent/,
    ],
    ...(
      [
        ['3', 'Aw'],
        ['17', 'EQ'],
        ['65539', 'AQAD'],
        ['0', 'AA'],
        ['nothing', ''],
        ['65537 with a zero in front', 'AAEAAQ'],
        ['65537 written otherwise', 'AQAB='],
        ['no base64', '!!!!'],
        ['a large one of four bytes', '_____w'],
      ] as const
    ).map(
      ([what, e]) =>
        [
          `the RSA exponent ${what}`,
          () => {
            const { n } = rsa.publicKey.export({ format: 'jwk' }) as { n: string };
            return proof({ alg: 'RS256', keys: rsa, jwk: { kty: 'RSA', n, e } });
          },
          /usual exponent/,
        ] as [string, () => string, RegExp],
    ),
    [
      'a real key with the exponent 3, rightly signed',
      () => proof({ alg: 'PS256', keys: generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 3 }) }),
      /usual exponent/,
    ],
    ['extensions', () => proof({ head: { crit: ['x'] } }), /crit/],
    [
      "someone else's key",
      () => proof({ jwk: generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }) }),
      /signature/,
    ],
    [
      'changed afterwards',
      () => {
        const [h, , s] = proof().split('.');
        return `${h}.${b64(JSON.stringify({ ...claims, htm: 'GET', jti: 'zzzzzzzzz' }))}.${s}`;
      },
      /signature/,
    ],
    ['no jti', () => proof({ body: { jti: undefined } }), /jti/],
    ['another method', () => proof({ body: { htm: 'POST' } }), /another method/],
    ['another app', () => proof({ body: { htu: 'https://wiki.apps.example.com/api/tickets' } }), /another address/],
    ['another path', () => proof({ body: { htu: `${URL_}/1` } }), /another address/],
    ['http instead of https', () => proof({ body: { htu: URL_.replace('https', 'http') } }), /another address/],
    ['htu is no address', () => proof({ body: { htu: 7 } }), /another address/],
    ['too old', () => proof({ body: { iat: NOW / 1000 - PROOF_MAX_AGE_S - 1 } }), /clock/],
    ['from the future', () => proof({ body: { iat: NOW / 1000 + PROOF_MAX_AHEAD_S + 1 } }), /clock/],
    ['iat as text', () => proof({ body: { iat: String(NOW / 1000) } }), /clock/],
    ['another token', () => proof({ body: { ath: 'x' } }), /ath/],
    ['no token named', () => proof({ body: { ath: undefined } }), /ath/],
  ])('refuses: %s', (_n, make, why) => {
    expect(() => check(make())).toThrow(why);
    expect(() => check(make())).toThrow(DpopError);
  });
  it("refuses another key than the token's before it looks at the signature", () => {
    const jkt = check(proof()).jkt;
    expect(check(proof(), { jkt }).jkt).toBe(jkt);
    const [h, b] = proof().split('.');
    expect(() => check(`${h}.${b}.AAAA`, { jkt: 'x'.repeat(43) })).toThrow(/another key/);
    expect(() => check(`${h}.${b}.AAAA`, { jkt })).toThrow(/signature/);
  });
  it('one path, however it is written: but an encoded slash is not a slash', () => {
    const t = (p: string) => targetOf(`https://a.example${p}`);
    expect(t('/%7Ebob/a%2d1')).toBe(t('/~bob/a-1'));
    expect(t('/a|b/é')).toBe(t('/a%7cb/%C3%a9'));
    expect(t('/x%2fy')).toBe(t('/x%2Fy'));
    expect(t('/x%2Fy')).not.toBe(t('/x/y'));
    expect(t('/a%20b')).not.toBe(t('/a+b'));
  });
  it('compares addresses, not their spelling', () => {
    expect(targetOf('HTTPS://Tickets.Apps.Example.com:443/api/tickets?x=1#y')).toBe(URL_);
    expect(targetOf('wss://a.example/x')).toBe('https://a.example/x');
    for (const u of ['file:///x', 'x', 'https://u:p@a/']) expect(targetOf(u)).toBeNull();
    expect(check(proof({ body: { htu: `${URL_}?status=open` } })).jti).toBeTruthy();
    expect(check(proof(), { token: undefined }).jti).toBeTruthy();
  });
});
