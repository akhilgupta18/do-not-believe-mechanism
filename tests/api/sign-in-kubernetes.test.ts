import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { request } from 'node:http';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { howToSignIn } from '../../apps/cli/src/client.ts';
import {
  FrameTap,
  fromPage,
  refusal,
  understand,
  userInCluster,
} from '../../apps/api/src/services/signIn/kubernetesGateway.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';
import { tempDir } from '../helpers/tmp.ts';

describe('Kubernetes requests, as DNB understands them', () => {
  const what = (m: string, u: string) => {
    const a = understand(m, u);
    return typeof a === 'string' ? a : [a.verb, a.group, a.namespace, a.resource, a.name, a.sub].join('|');
  };
  it('reads verb, namespace, resource and name like the cluster', () => {
    expect(what('GET', '/api/v1/namespaces/web/pods?limit=500')).toBe('list||web|pods||');
    expect(what('GET', '/api/v1/namespaces/web/pods?watch=true')).toBe('watch||web|pods||');
    expect(what('GET', '/apis/apps/v1/namespaces/web/deployments/shop')).toBe('get|apps|web|deployments|shop|');
    expect(what('PATCH', '/apis/apps/v1/namespaces/web/deployments/shop/scale')).toBe(
      'patch|apps|web|deployments|shop|scale',
    );
    expect(what('GET', '/api/v1/namespaces')).toBe('list|||namespaces||');
    expect(what('GET', '/api/v1/namespaces/web')).toBe('get||web|namespaces|web|');
    expect(what('PUT', '/api/v1/namespaces/web/finalize')).toBe('update||web|namespaces|web|finalize');
    expect(what('DELETE', '/api/v1/namespaces/web/pods')).toBe('deletecollection||web|pods||');
    expect(what('GET', '/api/v1/nodes/n1')).toBe('get|||nodes|n1|');
    expect(understand('GET', '/apis/apps/v1')).toMatchObject({ discovery: true });
    expect(understand('GET', '/apis/rbac.authorization.k8s.io/v1/clusterroles/system:node')).toMatchObject({
      path: '/apis/rbac.authorization.k8s.io/v1/clusterroles/system:node',
      name: 'system:node',
    });
  });
  it('an address that could be read in two ways is refused', () => {
    for (const u of [
      '/api/v1/namespaces/web/../kube-system/secrets',
      '/api/v1/namespaces/web%2F..%2Fkube-system/secrets',
      '/api/v1/namespaces/%2e%2e/secrets',
      '/api/v1//namespaces/web/pods',
      '/api/v1/namespaces/web\\pods',
      '/api/%zz',
      'http://other/api/v1/pods',
    ])
      expect(typeof understand('GET', u), u).toBe('string');
    for (const u of ['/metrics', '/logs/x', '/debug/pprof', '/api/v1/watch/namespaces/web/pods'])
      expect(typeof understand('GET', u), u).toBe('string');
    expect(typeof understand('CONNECT', '/api/v1/pods')).toBe('string');
    expect(typeof understand('POST', '/version')).toBe('string');
  });
  it('what leads past DNB is refused, and other namespaces when they are limited', () => {
    const no = (m: string, u: string, ns: string[] = []) =>
      refusal(understand(m, u) as Exclude<ReturnType<typeof understand>, string>, ns);
    expect(no('POST', '/api/v1/namespaces/web/pods/a/portforward')).toMatch(/port forwarding/);
    expect(no('GET', '/api/v1/namespaces/web/services/a/proxy/x')).toMatch(/proxying/);
    expect(no('GET', '/api/v1/nodes/n/proxy/pods')).toMatch(/proxying/);
    expect(no('POST', '/api/v1/namespaces/web/serviceaccounts/a/token')).toMatch(/tokens/);
    expect(no('GET', '/api/v1/pods')).toBeNull();
    expect(no('GET', '/api/v1/pods', ['web'])).toMatch(/only these namespaces/);
    expect(no('GET', '/apis/apps/v1/namespaces/kube-system/deployments', ['web'])).toMatch(/not open/);
    expect(no('GET', '/apis/apps/v1/namespaces/web/deployments', ['web'])).toBeNull();
    expect(no('GET', '/api/v1/namespaces/web', ['web'])).toBeNull();
    expect(no('DELETE', '/api/v1/namespaces/web', ['web'])).toMatch(/can't be changed/);
    expect(no('POST', '/apis/authorization.k8s.io/v1/selfsubjectaccessreviews', ['web'])).toBeNull();
    expect(no('GET', '/version', ['web'])).toBeNull();
  });
  it('web pages are told apart from programs; nobody gets a name the cluster knows', () => {
    const host = '127.0.0.1:16443';
    expect(fromPage({ host })).toBe(false);
    expect(fromPage({ host: 'localhost' })).toBe(false);
    expect(fromPage({ host, origin: 'https://evil.example' })).toBe(true);
    expect(fromPage({ host, 'sec-fetch-site': 'cross-site' })).toBe(true);
    expect(fromPage({ host: 'evil.example:16443' })).toBe(true);
    expect(fromPage({})).toBe(true);
    expect(userInCluster('alice@x.test')).toBe('dnb:alice@x.test');
    expect(userInCluster('alice@x.test', 'app|agent|agt_1')).toBe('dnb:agent:agt_1');
    expect(userInCluster('a\r\nb é')).toBe('dnb:a%0D%0Ab%20%C3%A9');
    expect(userInCluster('a%C3%A9')).not.toBe(userInCluster('aé')); // never two people under one name
  });
  it('the channels of a WebSocket, however it is cut, masked, long or in parts', () => {
    const frame = (first: number, payload: Buffer, mask?: Buffer) => {
      const n = payload.length;
      const h =
        n < 126
          ? Buffer.from([first, n])
          : n < 65536
            ? Buffer.from([first, 126, n >> 8, n & 255])
            : Buffer.concat([
                Buffer.from([first, 127, 0, 0, 0, 0]),
                Buffer.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]),
              ]);
      if (mask) h[1]! |= 0x80;
      return Buffer.concat([h, ...(mask ? [mask, Buffer.from(payload.map((x, i) => x ^ mask[i & 3]!))] : [payload])]);
    };
    const c = (n: number, s: string) => Buffer.concat([Buffer.from([n]), Buffer.from(s)]);
    const mask = Buffer.from([1, 2, 3, 4]);
    const all = Buffer.concat([
      frame(0x82, c(1, 'hello')),
      frame(0x82, c(0, 'typed'), mask),
      frame(0x89, Buffer.from('ping')),
      frame(0x89, Buffer.alloc(0)),
      frame(0x02, c(1, 'par')),
      frame(0x80, Buffer.from('ts')),
      frame(0x82, c(2, 'e'.repeat(300)), mask),
      frame(0x82, c(1, 'x'.repeat(70_000))),
    ]);
    for (const size of [1, 5, 1000, all.length]) {
      const got: Record<number, string> = {};
      const out: Buffer[] = [];
      const t = new FrameTap((ch, d) => {
        got[ch] = (got[ch] ?? '') + d;
      });
      t.on('data', (d: Buffer) => out.push(d));
      for (let i = 0; i < all.length; i += size) t.write(all.subarray(i, i + size));
      expect(got[0]).toBe('typed');
      expect(got[1]).toBe(`helloparts${'x'.repeat(70_000)}`);
      expect(got[2]).toBe('e'.repeat(300));
      expect(Object.keys(got)).toEqual(['0', '1', '2']);
    }
  });
});

/** A real, small Kubernetes and the real kubectl. Needs Docker and kubectl: DNB_TEST_KUBERNETES=1. */
const IMAGE = 'rancher/k3s:v1.34.1-k3s1@sha256:5e0707cfd1239b358ef73f3254bc3eadc027dd30cd5ec6ca41e29e47652a1b8c';
describe.skipIf(!process.env.DNB_TEST_KUBERNETES)('DNB signs in to Kubernetes', () => {
  let b: TcpBench;
  let appId = '';
  let ca = '';
  let token = '';
  let dir = '';
  const box = `dnb-test-k3s-${process.pid}`;
  const pod = 'shell';
  const root = (args: string[], input = '') =>
    execFileSync('docker', ['exec', '-i', box, 'kubectl', ...args], {
      input,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
  const settings = { kind: 'kubernetes', groups: ['dnb:developers'], serverName: 'kubernetes' };
  const kubectl = (port: number, args: string[], input = '') =>
    new Promise<{ code: number | null; out: string; err: string }>((done) => {
      const c = spawn(
        'kubectl',
        [
          '--kubeconfig',
          '/dev/null',
          '--cache-dir',
          join(dir, 'cache'),
          '--server',
          `http://127.0.0.1:${port}`,
          ...args,
        ],
        { env: { ...process.env, KUBECONFIG: '' } },
      );
      let out = '';
      let err = '';
      c.stdout.on('data', (d) => {
        out += d;
      });
      c.stderr.on('data', (d) => {
        err += d;
      });
      c.on('close', (code) => done({ code, out: out.trim(), err }));
      c.stdin.end(input);
    });
  const log = () =>
    b.h.db.query<{ result: string; reason: string | null; details: Record<string, unknown> }>(
      `SELECT result, reason, details FROM audit_events WHERE action = 'kubernetes.request' ORDER BY seq`,
    );
  const last = async () => (await b.admin.get(`/api/recordings?appId=${appId}`)).body.items[0];

  beforeAll(async () => {
    dir = tempDir('dnb-k8s-');
    // Now and then a container of this kind hangs while it starts: then a fresh one, once. Its log says why.
    const start = async () => {
      execFileSync(
        'docker',
        [
          'run',
          '-d',
          '--rm',
          '--privileged',
          '--name',
          box,
          '-p',
          '127.0.0.1::6443',
          '--tmpfs',
          '/run',
          '--tmpfs',
          '/var/run',
          IMAGE,
          'server',
          '--disable=traefik,servicelb,metrics-server,local-storage,coredns',
          '--disable-network-policy',
        ],
        { stdio: 'pipe' },
      );
      const until = Date.now() + 60_000;
      const ok = () =>
        spawnSync('docker', ['exec', box, 'kubectl', 'get', 'serviceaccount', 'default'], { stdio: 'pipe' }).status ===
        0;
      while (Date.now() < until) {
        if (ok()) return true;
        await new Promise((r) => setTimeout(r, 500));
      }
      const log = spawnSync('docker', ['logs', '--tail', '15', box], { encoding: 'utf8' });
      console.error(`the cluster did not start:\n${log.stdout}${log.stderr}`);
      spawnSync('docker', ['rm', '-f', '-v', box], { stdio: 'pipe' });
      return false;
    };
    if (!(await start()) && !(await start())) throw new Error('the cluster did not start, twice');
    const port = Number(
      execFileSync('docker', ['port', box, '6443/tcp'], { encoding: 'utf8' }).trim().split(':').at(-1),
    );
    root(
      ['apply', '-f', '-'],
      `
apiVersion: v1
kind: Namespace
metadata: { name: dnb }
---
apiVersion: v1
kind: ServiceAccount
metadata: { name: dnb, namespace: dnb }
---
apiVersion: v1
kind: Secret
metadata: { name: dnb-token, namespace: dnb, annotations: { kubernetes.io/service-account.name: dnb } }
type: kubernetes.io/service-account-token
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: { name: dnb-impersonate }
rules:
  - { apiGroups: [""], resources: [users], verbs: [impersonate] }
  - { apiGroups: [""], resources: [groups], verbs: [impersonate], resourceNames: ["dnb:developers"] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: dnb-impersonate }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: dnb-impersonate }
subjects: [{ kind: ServiceAccount, name: dnb, namespace: dnb }]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: { name: developers }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit }
subjects: [{ kind: Group, name: "dnb:developers", apiGroup: rbac.authorization.k8s.io }]
---
apiVersion: v1
kind: Pod
metadata: { name: ${pod}, namespace: default }
spec: { terminationGracePeriodSeconds: 0, containers: [{ name: main, image: "rancher/mirrored-library-busybox:1.37.0", command: [sleep, "3600"] }] }`,
    );
    ca = Buffer.from(
      root(['get', 'secret', 'dnb-token', '-n', 'dnb', '-o', 'jsonpath={.data.ca\\.crt}']),
      'base64',
    ).toString();
    token = Buffer.from(
      root(['get', 'secret', 'dnb-token', '-n', 'dnb', '-o', 'jsonpath={.data.token}']),
      'base64',
    ).toString();
    root(['wait', '--for=condition=Ready', `pod/${pod}`, '--timeout=90s']);
    b = await tcpBench();
    appId = await b.addApp({ alias: 'cluster', appType: 'kubernetes', port });
    const r = await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, ca, token });
    if (r.status !== 200) throw new Error(r.text);
  }, 220_000);
  afterAll(async () => {
    await b?.close();
    spawnSync('docker', ['stop', '-t', '1', box], { stdio: 'pipe' });
  }, 30_000);

  it('the settings: the test button, a wrong token, a wrong certificate, groups of the cluster itself', async () => {
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toEqual({
      ok: true,
      message: 'DNB can act for people in this cluster, and these groups may list pods.',
    });
    expect(JSON.stringify((await b.admin.get(`/api/apps/${appId}/sign-in`)).body)).not.toContain(token);
    expect(
      (await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, ca, groups: ['system:masters'] })).status,
    ).toBe(400);
    expect((await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings })).text).toContain('Enter the token'); // without the certificate it could go to somebody else
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, token });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({
      ok: false,
      message: expect.stringMatching(/certificate/),
    });
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, ca, token: `${token}x` });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({
      ok: false,
      message: expect.stringContaining('does not accept the token'),
    });
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, ca, token, groups: ['dnb:others'] });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({
      ok: false,
      message: expect.stringContaining('impersonate'),
    });
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, ca, token });
  }, 40_000);

  it('kubectl works as this person with the rights of the group, and every request is in the audit log', async () => {
    const { port, info } = await b.open(appId);
    expect(info.signIn).toMatchObject({ kind: 'kubernetes' });
    expect(howToSignIn(info, 16443)[0]).toContain('kubectl --kubeconfig /dev/null --server http://127.0.0.1:16443');
    const who = await kubectl(port, ['auth', 'whoami', '-o', 'json']);
    expect(JSON.parse(who.out).status.userInfo).toMatchObject({
      username: expect.stringMatching(/^dnb:alice@/),
      groups: expect.arrayContaining(['dnb:developers', 'system:authenticated']),
    });
    expect((await kubectl(port, ['get', 'pods', '-o', 'name'])).out).toBe('pod/shell');
    const yaml = 'apiVersion: v1\nkind: ConfigMap\nmetadata: { name: notes }\ndata: { a: "private-value" }\n';
    expect((await kubectl(port, ['apply', '-f', '-'], yaml)).out).toContain('created');
    expect((await kubectl(port, ['delete', 'configmap', 'notes'])).out).toContain('deleted');
    const no = await kubectl(port, ['get', 'nodes']);
    expect(no.code).toBe(1);
    expect(no.err).toContain('dnb:alice@'); // said by the cluster
    expect((await kubectl(port, ['port-forward', 'pod/shell', '18080:80'])).err).toContain('not available through DNB');
    await expect
      .poll(async () =>
        (await log())
          .filter((e) => e.details.resource === 'configmaps')
          .map((e) => `${e.details.verb} ${e.details.name ?? ''} ${e.result}`),
      )
      .toEqual(expect.arrayContaining(['create  success', 'delete notes success']));
    const all = await log();
    expect(all).toContainEqual(
      expect.objectContaining({
        result: 'denied',
        details: expect.objectContaining({ verb: 'list', resource: 'nodes', status: 403 }),
      }),
    );
    expect(all.some((e) => e.details.subresource === 'portforward' && e.result === 'denied')).toBe(true);
    expect(all).toContainEqual(
      expect.objectContaining({
        details: expect.objectContaining({ command: 'kubectl get', namespace: 'default', resource: 'pods' }),
      }),
    );
    expect(JSON.stringify(all)).not.toContain('private-value');
  }, 60_000);

  it('nobody can say who they are: names, tokens and pages of a browser', async () => {
    const { port } = await b.open(appId);
    const ask = (headers: Record<string, string>, path = '/apis/authentication.k8s.io/v1/selfsubjectreviews') =>
      new Promise<{ code: number; text: string }>((done, fail) => {
        const body = JSON.stringify({ kind: 'SelfSubjectReview', apiVersion: 'authentication.k8s.io/v1' });
        const r = request(
          {
            host: '127.0.0.1',
            port,
            method: 'POST',
            path,
            headers: { 'content-type': 'application/json', ...headers },
          },
          (res) => {
            let text = '';
            res.on('data', (d) => {
              text += d;
            });
            res.on('end', () => done({ code: res.statusCode!, text }));
          },
        );
        r.on('error', fail);
        r.end(body);
      });
    const r = await ask({
      'impersonate-user': 'admin',
      'impersonate-group': 'system:masters',
      'x-remote-user': 'admin',
      authorization: 'Bearer nonsense',
    });
    expect(r.code).toBe(201);
    const u = JSON.parse(r.text).status.userInfo;
    expect(u.username).toMatch(/^dnb:alice@/);
    expect(u.groups).not.toContain('system:masters');
    for (const h of [
      { origin: 'https://evil.example' },
      { host: 'evil.example' },
      { 'sec-fetch-site': 'none' },
    ] as Record<string, string>[])
      expect(await ask(h)).toMatchObject({ code: 403, text: expect.stringContaining('web pages') });
  }, 30_000);

  it('exec is recorded: commands, exit codes, terminals; access that ends closes it', async () => {
    const o = await b.open(appId);
    const r = await kubectl(
      o.port,
      ['exec', '-i', pod, '--', 'sh', '-c', 'cat; echo to-err >&2; exit 7'],
      'typed-input',
    );
    expect(r).toMatchObject({ code: 7, out: 'typed-input' });
    expect(r.err).toContain('to-err');
    await expect.poll(async () => (await last())?.ended_at, { timeout: 8000 }).toBeTruthy();
    const { recording, events } = (await b.admin.get(`/api/recordings/${(await last()).id}`)).body as {
      recording: { login: string; kind: string };
      events: { k: string; d?: string; code?: number; command?: string }[];
    };
    const text = (k: string) =>
      events
        .filter((e) => e.k === k)
        .map((e) => e.d)
        .join('');
    expect(recording).toMatchObject({ kind: 'kubernetes', login: 'default/shell' });
    expect([text('in'), text('out'), text('err').trim()]).toEqual(['typed-input', 'typed-input', 'to-err']);
    expect(events.find((e) => e.k === 'exit')!.code).toBe(7);
    expect(events.find((e) => e.k === 'start')!.command).toContain('exit 7');
    writeFileSync(join(dir, 'big'), Buffer.alloc(3_000_000, 97));
    expect((await kubectl(o.port, ['cp', join(dir, 'big'), `${pod}:/tmp/big`])).code).toBe(0);
    expect((await kubectl(o.port, ['exec', pod, '--', 'wc', '-c', '/tmp/big'])).out).toContain('3000000');
    const running = kubectl(o.port, ['exec', pod, '--', 'sh', '-c', 'echo begun; sleep 100']);
    await expect
      .poll(
        async () => {
          const x = await last();
          return (
            x.ended_at === null &&
            JSON.stringify((await b.admin.get(`/api/recordings/${x.id}`)).body.events).includes('begun')
          );
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    await b.admin.post(`/api/sessions/${o.sessionId}/terminate`, { reason: 'test' });
    expect((await running).code).not.toBe(0);
  }, 60_000);

  it('a program in the cluster signs in to DNB with its own short token, without a stored secret', async () => {
    const audience = new URL(b.h.app.deps.config.webOrigin).origin;
    const { issuer } = JSON.parse(root(['get', '--raw', '/.well-known/openid-configuration'])) as { issuer: string };
    const { keys } = JSON.parse(root(['get', '--raw', '/openid/v1/jwks'])) as { keys: object[] };
    const s = (await b.admin.post('/api/agents', { name: 'In k3s', kind: 'service', requireDpop: false })).body;
    const t = await b.admin.post(`/api/agents/${s.id}/trusts`, {
      issuer,
      subject: 'system:serviceaccount:default:default',
      keys,
    });
    expect(t.status, t.text).toBe(201);
    const ask = async (account: string, aud: string) =>
      (
        await b.h.app.inject({
          method: 'POST',
          url: '/oauth2/token',
          payload: {
            grant_type: 'client_credentials',
            client_id: t.body.clientId,
            client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            client_assertion: root([
              'create',
              'token',
              account,
              ...(account === 'dnb' ? ['-n', 'dnb'] : []),
              `--audience=${aud}`,
              '--duration=10m',
            ]),
          },
        })
      ).statusCode;
    expect(await ask('default', audience)).toBe(200);
    expect(await ask('dnb', audience)).toBe(401);
    expect(await ask('default', 'https://kubernetes.default.svc')).toBe(401);
  }, 30_000);

  it('only some namespaces, and somebody has to watch a terminal', async () => {
    await b.admin.put(`/api/apps/${appId}/sign-in`, { ...settings, ca, namespaces: ['default'], watch: true });
    const { port } = await b.open(appId);
    expect((await kubectl(port, ['get', 'pods', '-o', 'name'])).out).toBe('pod/shell');
    expect((await kubectl(port, ['get', 'pods', '-A'])).err).toContain('only these namespaces are open to you');
    expect((await kubectl(port, ['get', 'secrets', '-n', 'dnb'])).err).toContain('not open to you');
    const waiting = kubectl(port, ['exec', pod, '--', 'echo', 'seen']);
    await expect.poll(async () => (await last())?.waiting, { timeout: 8000 }).toBe(true);
    expect((await b.admin.post(`/api/recordings/${(await last()).id}/watch`)).status).toBe(200);
    expect((await waiting).out).toBe('seen');
  }, 40_000);
});
