import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('node:dns', async (load) => ({
  ...(await load<typeof import('node:dns')>()),
  lookup: (host: string, _o: unknown, cb: (e: null, a: { address: string; family: number }[]) => void) =>
    cb(null, [
      {
        address: host === 'fine.corp' ? '10.1.2.3' : host === 'meta.corp' ? '169.254.169.254' : '127.0.0.1',
        family: 4,
      },
    ]),
}));
const { allowedLinkLocal, forbiddenAddress, guardedLookup, onOwnList, parseAllowedTargets, targetDenied } =
  await import('./target-guard.ts');

it('the address is checked again at the moment of dialling: a name may lead elsewhere by then (DNS rebinding)', async () => {
  const dial = (host: string) =>
    new Promise<string>((r) =>
      guardedLookup(443)(host, {}, ((e: Error | null, a: string) => r(e ? e.message : a)) as never),
    );
  expect(await dial('fine.corp')).toBe('10.1.2.3');
  expect(await dial('localhost')).toBe('127.0.0.1');
  expect(await dial('app.corp')).toMatch(/refusing to connect.*loopback/);
  expect(await dial('meta.corp')).toMatch(/refusing to connect.*metadata/);
});

afterEach(() => vi.unstubAllEnvs());

it('single link-local addresses can be allowed; nothing else opens with them', async () => {
  expect(await targetDenied('169.254.10.5', 443)).toMatch(/link-local/);
  vi.stubEnv('DNB_ALLOW_LINK_LOCAL', '169.254.10.5, fe80::5');
  expect(await targetDenied('169.254.10.5', 443)).toBeNull();
  expect(await targetDenied('[fe80::5]', 443)).toBeNull();
  for (const still of [
    ...['169.254.10.6', '169.254.169.254', '169.254.170.2', '100.100.100.200', '168.63.129.16', '0.0.0.0', '224.0.0.1'],
    ...['fd00:ec2::254', '::ffff:169.254.169.254', '64:ff9b::a9fe:a9fe', 'fe80::a9fe:a9fe', 'fe80::6'],
  ])
    expect(forbiddenAddress(still), still).toBe(true);
  expect(await targetDenied('metadata.google.internal', 443)).toMatch(/metadata/);
});

it('a value that would open more is refused, also the old "true"', () => {
  for (const bad of ['true', '169.254.0.0/16', '10.0.0.1', '100.100.100.200', 'host.corp'])
    expect(() => allowedLinkLocal(bad), bad).toThrow(/not a link-local address/);
  for (const bad of ['169.254.169.254', '169.254.170.23', '169.254.10.5,169.254.42.42', 'fe80::a9fe:a9fe'])
    expect(() => allowedLinkLocal(bad), bad).toThrow(/never reachable/);
  expect(() => allowedLinkLocal('')).not.toThrow();
  // Even if such a list were in force, the check itself says no.
  vi.stubEnv('DNB_ALLOW_LINK_LOCAL', '169.254.169.254');
  expect(forbiddenAddress('169.254.169.254')).toBe(true);
});

describe("the connector's own list", () => {
  const dial = (host: string, port = 443) =>
    new Promise<string>((r) =>
      guardedLookup(port)(host, {}, ((e: Error | null, a: string) => r(e ? e.message : a)) as never),
    );
  const allowed = (list: string, host: string, port: number, addresses: string[] = []) => {
    vi.stubEnv('DNB_ALLOWED_TARGETS', list);
    return onOwnList(host, port, addresses);
  };

  it('networks and addresses count for the address that is dialled, with their port', () => {
    const list = '10.20.0.0/16:443, 10.9.9.9:22 [fd12::/64]:8000-8100';
    for (const [ip, port] of [
      ['10.20.3.4', 443],
      ['10.9.9.9', 22],
      ['fd12::7', 8000],
      ['fd12::7', 8100],
    ] as const)
      expect(allowed(list, ip, port, [ip]), `${ip} ${port}`).toBe(true);
    for (const [ip, port] of [
      ['10.21.0.1', 443],
      ['10.20.3.4', 22],
      ['10.9.9.8', 22],
      ['fd12:0:0:1::7', 8000],
      ['fd12::7', 8101],
    ] as const)
      expect(allowed(list, ip, port, [ip]), `${ip} ${port}`).toBe(false);
    expect(allowed(list, 'app.corp', 443, ['10.20.0.1'])).toBe(true); // a name that leads into a listed network
    expect(allowed(list, 'app.corp', 443, ['10.20.0.1', '10.99.0.1'])).toBe(false); // every one of its addresses
    expect(allowed(list, 'app.corp', 443, [])).toBe(false); // or none at all
  });

  it('names: exactly, or everything below', () => {
    const list = '*.corp.internal:443,DB1.example.com.:5432';
    for (const [n, p] of [
      ['wiki.corp.internal', 443],
      ['a.b.CORP.internal.', 443],
      ['db1.example.com', 5432],
    ] as const)
      expect(allowed(list, n, p), n).toBe(true);
    for (const [n, p] of [
      ['corp.internal', 443],
      ['evilcorp.internal', 443],
      ['wiki.corp.internal.evil.com', 443],
      ['wiki.corp.internal', 80],
      ['x.db1.example.com', 5432],
    ] as const)
      expect(allowed(list, n, p, ['10.0.0.1']), n).toBe(false);
  });

  it('is asked before and at the moment of dialling, and opens no special address', async () => {
    vi.stubEnv('DNB_ALLOWED_TARGETS', '10.1.0.0/16:443');
    expect(await dial('fine.corp')).toBe('10.1.2.3');
    expect(await dial('fine.corp', 22)).toMatch(/own list/);
    expect(await targetDenied('10.1.2.3', 443)).toBeNull();
    expect(await targetDenied('10.2.2.3', 443)).toMatch(/own list/);
    vi.stubEnv('DNB_ALLOWED_TARGETS', '0.0.0.0/0:*,meta.corp:*,app.corp:*');
    expect(await dial('meta.corp')).toMatch(/metadata/);
    expect(await dial('app.corp')).toMatch(/loopback/);
    expect(await targetDenied('169.254.169.254', 80)).toMatch(/metadata/);
  });

  it('a mistake is said, never taken for "everything"', () => {
    for (const bad of [
      ...[
        '10.20.0.0/16',
        '10.20.0.0/33:443',
        '10.20.0.0/:443',
        '10.20.0:443',
        '10.0.0.1/8/8:1',
        'fd12::1:443',
        '[fd12::/129]:1',
      ],
      ...[
        'host',
        'host:',
        'host:0',
        'host:70000',
        'host:9-1',
        '*:443',
        'a.*.corp:443',
        '-a.corp:443',
        'https://a.corp:443',
        ':443',
      ],
    ])
      expect(() => parseAllowedTargets(bad), bad).toThrow(/DNB_ALLOWED_TARGETS/);
    expect(parseAllowedTargets(' , ')).toBeNull();
    expect(parseAllowedTargets('a.corp:1,10.0.0.0/8:*')!.size).toBe(2);
  });
});
