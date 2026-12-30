/** Addresses, names, sentences and files from strangers, broken at random. */
import { isIP } from 'node:net';
import { describe, expect, it } from 'vitest';
import { describePolicy, ipInCidr, isValidCidr, parseNaturalPolicy } from '@dnb/policy';
import { forbiddenAddress } from '../../apps/connector/src/target-guard.ts';
import { verifyProof } from '../../apps/api/src/lib/dpop.ts';
import { openReleases } from '../../apps/api/src/lib/releases.ts';
import { parseDotEnv } from '../../apps/api/src/lib/scrub.ts';
import { isPrivateAddress, rateKey } from '../../apps/api/src/lib/ssrf.ts';
import { cookiesForApp, holdCookie, learnCookies, releaseHeld } from '../../apps/api/src/services/proxy/cookies.ts';
import {
  isolatedFile,
  redactQuery,
  rewriteLocation,
  safeRelativePath,
  sameOriginWrite,
} from '../../apps/api/src/services/proxy/rules.ts';
import { overridesMethod } from '../../apps/api/src/services/proxy/body.ts';
import { Countries } from '../../apps/api/src/services/countryFile.ts';
import { jamfServer } from '../../apps/api/src/services/mdmClients.ts';
import { authnClassRefs } from '../../apps/api/src/services/saml.ts';
import { closeReason, controlMessage } from '../../apps/api/src/services/streams.ts';
import { country, countryFile } from '../helpers/countryFile.ts';
import { attack, broken, brokenText, type Dice } from './attack.ts';

const PRIVATE = [
  [10, 8],
  [127, 8],
  [0, 8],
  [169 * 256 + 254, 16],
  [192 * 256 + 168, 16],
  [172 * 16 + 1, 12],
  [100 * 4 + 1, 10],
  [224 / 16, 4],
  [240 / 16, 4],
] as const;
/** Worked out with numbers instead of a library. */
const privateV4 = (n: number) => PRIVATE.some(([p, bits]) => Math.floor(n / 2 ** (32 - bits)) === p);
const v4 = (n: number) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
/** The ways to write an IPv4 address inside an IPv6 one that lead to that IPv4 address. */
const written = (d: Dice, n: number) => {
  const hex = `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  return d.pick([
    v4(n),
    `::ffff:${v4(n)}`,
    `::ffff:${hex}`,
    `0:0:0:0:0:ffff:${hex}`,
    `::FFFF:${hex.toUpperCase()}`,
    `0000:0000:0000:0000:0000:ffff:${v4(n)}`,
    `64:ff9b::${v4(n)}`,
    `64:ff9b::${hex}`,
    `2002:${hex}::`,
    `2002:${hex}::1`,
  ]);
};

describe('addresses', () => {
  it("an internal address is internal however it is written: for the control plane and for a connector's metadata guard", async () => {
    await attack(
      (d) => {
        const n = d.chance(0.6)
          ? d.pick([
              0x0a000001, 0x7f000001, 0xa9fea9fe, 0xc0a80101, 0xac100001, 0x64400001, 0, 0xe0000001, 0xffffffff,
            ]) + d.int(3)
          : d.int(2 ** 32);
        const how = written(d, n >>> 0);
        if (!isIP(how)) return;
        if (privateV4(n >>> 0)) expect(isPrivateAddress(how), how).toBe(true);
        if (Math.floor((n >>> 0) / 65536) === 169 * 256 + 254) expect(forbiddenAddress(how), how).toBe(true);
      },
      { atLeast: 5000 },
    );
  });
  it('what is no address counts as internal, and ranges are compared as numbers', async () => {
    await attack(
      (d) => {
        const t = brokenText(d, ['10.0.0.1', '::1', 'fe80::1%eth0', '[::ffff:1.2.3.4]']);
        if (!isIP(t.replace(/^\[|\]$/g, ''))) expect(isPrivateAddress(t), t).toBe(true);
        expect(typeof rateKey(t)).toBe('string');
        const bits = d.int(33);
        const a = d.int(2 ** 32);
        const b = d.chance(0.5) ? a ^ (1 << d.int(32)) : d.int(2 ** 32);
        expect(ipInCidr(v4(b >>> 0), `${v4(a)}/${bits}`)).toBe(
          bits === 0 || Math.floor((b >>> 0) / 2 ** (32 - bits)) === Math.floor(a / 2 ** (32 - bits)),
        );
        const c = brokenText(d, ['10.0.0.0/8', '2001:db8::/32', '10.0.0.0/']);
        if (!isValidCidr(c)) expect(ipInCidr('10.1.1.1', c), c).toBe(false);
      },
      { atLeast: 1000 },
    );
  });
  it('a Jamf server is a plain public name', async () => {
    await attack((d) => {
      const s = jamfServer(brokenText(d, ['acme.jamfcloud.com', 'https://jamf.corp.test:8443/']));
      if (s) {
        const u = new URL(`https://${s}`);
        expect(u.hostname).toBe(s.replace(/:\d+$/, ''));
        expect([u.username, u.pathname, u.search]).toEqual(['', '/', '']);
      }
    });
  });
});

describe('sentences and files', () => {
  it('a rule in words: understood or not, and quickly', async () => {
    const refs = { groups: [{ id: 'g1', name: 'Finance' }], apps: [{ id: 'a1', name: 'Grafana' }] };
    await attack(
      (d) => {
        const r = parseNaturalPolicy(
          brokenText(d, [
            'Allow Finance to access Grafana from registered devices with MFA',
            'Block everyone from KP and RU except between 9 and 17',
            'Allow Finance to read Grafana on weekdays with a risk score below 30',
          ]).slice(0, 500),
          refs,
        );
        if (r.draft) expect(describePolicy(r.draft as never, refs).length).toBeGreaterThan(3);
      },
      { slowMs: 200 },
    );
  });
  it('a country file, a release file, settings and tokens: read, or refused with an error', async () => {
    const file = countryFile({
      '8.8.8.0/24': country('US'),
      '5.1.0.0/16': country('DE'),
      '193.0.6.0/24': country('NL'),
    });
    await attack(
      (d) => {
        const c = new Countries();
        try {
          c.use(broken(d, [file]));
        } catch (e) {
          expect((e as Error).message).toBeTruthy();
        }
        expect(c.countryOf('8.8.8.8') ?? 'US').toMatch(/^[A-Z]{2}$/);
        expect(() => openReleases(brokenText(d, ['{"payload":"e30","signature":"AAAA","keyId":"x"}']))).toThrow();
        expect(Object.keys(parseDotEnv(brokenText(d, ['A=\'b c\'\nB="x\\n"\n#c\nC=1']))).length).toBeLessThan(200);
        expect(() =>
          verifyProof(
            brokenText(d, ['eyJhbGciOiJFUzI1NiIsInR5cCI6ImRwb3Arand0IiwiandrIjp7fX0.eyJodG0iOiJHRVQifQ.AAAA']),
            { method: 'GET', urls: ['https://x.test/'] } as never,
          ),
        ).toThrow();
      },
      { slowMs: 500 },
    );
  });
  it('XML from a sign-in service', async () => {
    await attack(
      (d) => {
        expect(
          Array.isArray(
            authnClassRefs(
              brokenText(d, [
                '<a:Assertion><a:AuthnStatement><a:AuthnContext><a:AuthnContextClassRef>urn:x:mfa</a:AuthnContextClassRef></a:AuthnContext></a:AuthnStatement></a:Assertion>',
                '<!DOCTYPE x [<!ENTITY a "b">]><Assertion>&a;</Assertion>',
              ]),
            ),
          ),
        ).toBe(true);
      },
      { slowMs: 200 },
    );
  });
  it('what a connector says', async () => {
    await attack((d) => {
      const m = controlMessage(
        brokenText(d, [
          '{"t":"opened","sid":1,"win":65536}',
          '{"t":"close","sid":1,"msg":"x","lost":true}',
          'null',
          '[]',
        ]),
      );
      if (m) {
        expect(typeof m.sid).toBe('number');
        expect(m.win === undefined || Number.isFinite(m.win)).toBe(true);
      }
      const r = closeReason(brokenText(d, ['x', 'ü'.repeat(80), '😀'.repeat(60)]).toWellFormed());
      expect(Buffer.byteLength(r)).toBeLessThanOrEqual(123);
    });
  });
});

describe('what a browser and an app send through the broker', () => {
  const COOKIES = [
    'a=1; dnb_session=x; __Host-dnb_app=y; b="2; 3"',
    '__Host-h_a=1',
    'sid=x; Path=/; Domain=.example.com; HttpOnly',
    '__Secure-dnb_csrf=1; SameSite=None',
  ];
  it("no cookie of DNB's reaches an app, and none of an app's passes for one of DNB's", async () => {
    await attack(
      (d) => {
        const c = brokenText(d, COOKIES).replace(/[\r\n\0]/g, '');
        const sent = cookiesForApp(c, '/x', learnCookies([], [c]) ?? []);
        for (const one of sent.split(';')) expect(one.trim(), c).not.toMatch(/^(__Host-|__Secure-)?dnb_/i);
        if (/^\s*(__Host-|__Secure-)?dnb_/i.test(c)) return; // dropped before (PLATFORM_COOKIE_RE)
        const held = holdCookie(c, true, '/x');
        expect(held.trim(), c).not.toMatch(/^(__Host-|__Secure-)?dnb_/i);
        expect(held).not.toMatch(/[\r\n\0]/);
        expect(Array.isArray(releaseHeld([c], brokenText(d, COOKIES)))).toBe(true);
      },
      { slowMs: 1000, atLeast: 1000 },
    );
  });
  it("a way back stays here, and a redirect doesn't become another site", async () => {
    await attack(
      (d) => {
        const p = safeRelativePath(
          brokenText(d, ['/portal?x=1', '//evil.test/x', '/\\evil.test', '/a/../b', 'https://evil.test']),
        );
        if (p) expect(new URL(p, 'https://dnb.test').origin, JSON.stringify(p)).toBe('https://dnb.test');
        expect(
          typeof rewriteLocation(brokenText(d, ['http://wiki.corp:80/x', '/y', '//z']), {
            internal_host: 'wiki.corp',
            internal_port: 80,
          }),
        ).toBe('string');
        expect(typeof redactQuery(brokenText(d, ['/x?token=1&a=2#f']))).toBe('string');
        const h = {
          'content-type': brokenText(d, ['application/pdf', 'text/html; charset=utf-8']),
          'content-disposition': brokenText(d, ['attachment; filename=x']),
          origin: brokenText(d, ['https://a.test', 'null']),
          'x-http-method-override': 'DELETE',
        };
        expect(typeof isolatedFile(h)).toBe('boolean');
        expect(typeof sameOriginWrite(h, 'https://a.test', true)).toBe('boolean');
        expect(overridesMethod(h, brokenText(d, ['/x?_method=DELETE']))).toBe(true);
      },
      { slowMs: 1000, atLeast: 1000 },
    );
  });
});
