/** What kubectl and a cluster send, broken at random. The namespace limit and the refusals depend on DNB reading an address as the cluster does. */
import { describe, expect, it } from 'vitest';
import { FrameTap, refusal, understand, userInCluster } from '../../apps/api/src/services/signIn/kubernetesGateway.ts';
import { attack, broken, brokenText, type Dice, pieces } from './attack.ts';

const PATHS = [
  '/api/v1/namespaces/web/pods',
  '/api/v1/namespaces/web/pods/a/log?follow=true',
  '/api/v1/namespaces/web/pods/a/exec?command=sh&stdin=true',
  '/apis/apps/v1/namespaces/web/deployments/x/scale',
  '/api/v1/nodes',
  '/api/v1/namespaces/web',
  '/api/v1/namespaces/web/finalize',
  '/api/v1/namespaces/web/status',
  '/version',
  '/openapi/v3/apis/apps/v1',
  '/api/v1/namespaces/web/services/x/proxy/secret',
  '/api/v1/proxy/namespaces/web/pods/x',
  '/api/v1/watch/namespaces/web/pods',
  '/api/v1/namespaces/web/serviceaccounts/d/token',
  '/api/v1/namespaces/web/pods/a/portforward',
  '/apis/authorization.k8s.io/v1/selfsubjectaccessreviews',
  '/api/v1/namespaces/kube-system/secrets/x',
  '/api/v1/pods?watch=1',
  '/apis/x.io/v1/namespaces/web/things/system%3Aa',
  '/metrics',
  '/logs/x',
];

/** The cluster's own way to read an address (k8s.io/apiserver pkg/endpoints/request/requestinfo.go), written down here once more. */
function cluster(url: string): { namespace: string; resource: string; name: string; sub: string } | null {
  const raw = url.split('?')[0]!;
  let p: string[];
  try {
    p = decodeURIComponent(raw)
      .split('/')
      .filter((x, i, all) => x !== '' || (i !== 0 && i !== all.length - 1));
  } catch {
    return null;
  }
  if (p.length < 3) return null;
  const prefix = p.shift();
  if (prefix !== 'api' && prefix !== 'apis') return null;
  if (prefix === 'apis') {
    if (p.length < 3) return null;
    p.shift();
  }
  p.shift();
  if (['proxy', 'watch'].includes(p[0]!)) {
    if (p.length < 2) return null;
    p.shift();
  }
  let namespace = '';
  if (p[0] === 'namespaces') {
    if (p.length > 1) {
      namespace = p[1]!;
      if (p.length > 2 && p[2] !== 'status' && p[2] !== 'finalize') p = p.slice(2);
    }
  }
  return { namespace, resource: p[0] ?? '', name: p[1] ?? '', sub: p[2] ?? '' };
}

describe('Kubernetes', () => {
  it('whatever the address: the cluster reads what goes on exactly as DNB did', async () => {
    let went = 0;
    await attack(
      (d) => {
        const url = brokenText(d, PATHS).toWellFormed();
        const a = understand(d.pick(['GET', 'POST', 'DELETE', 'PUT', 'PATCH', 'TRACE', 'get', '']), url);
        if (typeof a === 'string') return;
        went++;
        const again = understand('GET', a.path);
        if (a.verb !== 'deletecollection' && typeof again !== 'string')
          expect({ n: again.namespace, r: again.resource, s: again.sub, m: again.name }).toEqual({
            n: a.namespace,
            r: a.resource,
            s: a.sub,
            m: a.name,
          });
        expect(a.path.split('?')[0]).toMatch(/^\/[\x21-\x7e]*$/);
        expect(a.path.split('?')[0]).not.toMatch(/\/\.\.?(\/|$)|\/\/./);
        if (a.discovery) {
          expect(cluster(a.path)?.resource ?? '').toBe('');
          return;
        }
        expect(cluster(a.path)).toEqual({ namespace: a.namespace, resource: a.resource, name: a.name, sub: a.sub });
        // With a limit to "web", nothing in another namespace goes on, and never what would lead past DNB.
        if (refusal(a, ['web']) === null) {
          const c = cluster(a.path)!;
          if (!/^self(subject|user)/.test(c.resource)) expect(c.namespace).toBe('web');
          expect(['proxy', 'portforward']).not.toContain(c.sub);
          expect(c.resource === 'serviceaccounts' && c.sub === 'token').toBe(false);
        }
      },
      { atLeast: 3000 },
    );
    expect(went).toBeGreaterThan(100);
  });
  it('a name in the cluster is one line of plain letters, whoever it is', async () => {
    await attack((d) => {
      expect(
        userInCluster(
          brokenText(d, ['alice@example.com', 'Zoë|agent|x']).toWellFormed(),
          brokenText(d, ['t|user|u1', 't|agent|agt_1']),
        ),
      ).toMatch(/^dnb:/);
      expect(userInCluster(brokenText(d, ['alice@example.com']).toWellFormed())).toMatch(/^dnb:[\x21-\x7e]*$/);
    });
  });
});

/** A WebSocket message in one or several frames, as a client (masked) or a server sends it. */
function frames(d: Dice, channel: number, data: Buffer, masked: boolean): Buffer {
  const whole = Buffer.concat([Buffer.from([channel]), data]);
  const out: Buffer[] = [];
  let at = 0;
  let first = true;
  do {
    const n = d.chance(0.5) ? whole.length - at : Math.min(whole.length - at, 1 + d.int(200));
    const part = whole.subarray(at, at + n);
    at += n;
    const fin = at >= whole.length;
    const head = [(fin ? 0x80 : 0) | (first ? 2 : 0)];
    const bit = masked ? 0x80 : 0;
    const len = Buffer.alloc(8);
    if (n < 126 && d.chance(0.9)) head.push(bit | n);
    else if (n < 65536) {
      head.push(bit | 126, n >> 8, n & 255);
    } else {
      len.writeBigUInt64BE(BigInt(n));
      head.push(bit | 127, ...len);
    }
    const mask = d.bytes(4);
    out.push(Buffer.from(head), ...(masked ? [mask, Buffer.from(part.map((x, i) => x ^ mask[i & 3]!))] : [part]));
    first = false;
    if (!fin && d.chance(0.3)) out.push(Buffer.from([0x89, masked ? 0x80 : 0, ...(masked ? [1, 2, 3, 4] : [])])); // a ping in between
  } while (at < whole.length);
  return Buffer.concat(out);
}
const tap = async (parts: Buffer[]) => {
  const seen: [number, string][] = [];
  let error: Error | null = null;
  const out: Buffer[] = [];
  const t = new FrameTap((c, b) => {
    const last = seen.at(-1);
    if (last?.[0] === c) last[1] += b.toString('hex');
    else seen.push([c, b.toString('hex')]);
  });
  t.on('data', (b: Buffer) => out.push(b));
  t.on('error', (e) => {
    error = e;
  });
  for (const p of parts) t.write(p);
  t.end();
  await new Promise((r) => {
    t.once('close', r);
  });
  return { seen, error, out: Buffer.concat(out) };
};

describe('terminals in containers', () => {
  it('every byte is recorded under its channel, however the messages were cut', async () => {
    await attack(async (d) => {
      const masked = d.chance(0.5);
      const want: [number, string][] = [];
      const parts: Buffer[] = [];
      for (let i = d.int(5); i >= 0; i--) {
        const c = d.int(5);
        const data = d.bytes(d.pick([0, 1, 5, 125, 126, 300]));
        parts.push(frames(d, c, data, masked));
        if (!data.length) continue;
        const last = want.at(-1);
        if (last?.[0] === c) last[1] += data.toString('hex');
        else want.push([c, data.toString('hex')]);
      }
      const all = Buffer.concat(parts);
      const r = await tap(pieces(d, all));
      expect(r.error).toBeNull();
      expect(r.out.equals(all)).toBe(true);
      expect(r.seen).toEqual(want);
    });
  });
  it('nonsense passes as it is and breaks nothing', async () => {
    await attack(async (d) => {
      const b = broken(d, [frames(d, 1, d.bytes(20), true), frames(d, 0, d.bytes(3), false)]);
      const r = await tap(pieces(d, b));
      expect(r.error).toBeNull();
      expect(r.out.equals(b)).toBe(true);
      expect((await tap([b])).seen).toEqual(r.seen);
    });
  });
});
