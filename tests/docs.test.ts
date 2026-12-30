import { execFile, execFileSync, spawnSync } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, normalize, relative, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { VERSION } from '../apps/api/src/lib/version.ts';
import { SETTINGS } from '../apps/api/src/services/diagnostics.ts';
import { Client, createHarness, FakeConnector, type Harness } from './helpers/harness.ts';

/** The documentation stays true: links lead somewhere, every setting is described, and the code people copy works. */
const root = resolve('.');
const inGit = execFileSync('/usr/bin/git', ['ls-files', '--cached', '--others', '--exclude-standard'], {
  encoding: 'utf8',
})
  .split('\n')
  .filter((f) => f && existsSync(f));
const files = inGit.filter((f) => f.endsWith('.md'));
/** What everybody gets: a file that is only on this computer (.gitignore) is a dead link for them. */
const published = (to: string) => {
  const p = normalize(to).replace(/\/$/, '');
  return p === '.' || inGit.includes(p) || inGit.some((f) => f.startsWith(`${p}/`));
};
const read = (f: string) => readFileSync(f, 'utf8');
const withoutCode = (s: string) => s.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
/** The anchors GitHub gives the headings of a page. */
const anchors = (f: string) =>
  new Set(
    [
      ...read(f)
        .replace(/```[\s\S]*?```/g, '')
        .matchAll(/^#{1,6} (.+)$/gm),
    ].map((m) =>
      m[1]!
        .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
        .replace(/[`*]/g, '')
        .trim()
        .toLowerCase()
        .replace(/[^\p{L}\p{N}\s_-]/gu, '')
        .replace(/\s/g, '-'),
    ),
  );
const block = (f: string, language: string) => new RegExp(`\`\`\`${language}\\n([\\s\\S]*?)\`\`\``).exec(read(f))![1]!;

describe('links', () => {
  it.each(files)('%s', (f) => {
    const broken: string[] = [];
    for (const [, target] of withoutCode(read(f)).matchAll(/\]\(([^)\s]+)\)/g)) {
      if (/^(https?:|mailto:)/.test(target!)) continue;
      const [path, anchor] = target!.split('#') as [string, string | undefined];
      const to = path ? join(dirname(f), path) : f;
      if (!published(to)) broken.push(target!);
      else if (anchor && to.endsWith('.md') && !anchors(to).has(anchor)) broken.push(target!);
    }
    expect(broken).toEqual([]);
  });

  it('what the software and the deployment files refer to exists', () => {
    const broken: string[] = [];
    let n = 0;
    for (const f of execFileSync(
      '/usr/bin/git',
      ['grep', '-lE', 'docs/[a-zA-Z/-]+\\.md', '--', ':!*.md', ':!.gitignore', ':!tests/docs.test.ts'],
      { encoding: 'utf8' },
    )
      .split('\n')
      .filter(Boolean)) {
      for (const [ref, path, anchor] of read(f).matchAll(/(docs\/[a-zA-Z/-]+\.md)(?:#([a-z0-9-]+))?/g)) {
        n++;
        if (!published(path!) || (anchor && !anchors(path!).has(anchor))) broken.push(`${f}: ${ref}`);
      }
    }
    expect(broken).toEqual([]);
    expect(n).toBeGreaterThan(20);
  });

  it('every page can be reached from the README', () => {
    const seen = new Set<string>();
    const queue = ['README.md'];
    while (queue.length) {
      const f = queue.pop()!;
      if (seen.has(f)) continue;
      seen.add(f);
      for (const [, t] of withoutCode(read(f)).matchAll(/\]\(([^)\s#]+)/g)) {
        const to = /^https?:/.test(t!) ? '' : relative(root, join(root, dirname(f), t!));
        if (to.endsWith('.md') && existsSync(to)) queue.push(to);
      }
    }
    expect(files.filter((f) => f.startsWith('docs/') && !seen.has(f))).toEqual([]);
  });
});

describe('Every feature, step by step', () => {
  const page = read('docs/flows.md');
  const flows = [...page.matchAll(/^### (.+)\n([\s\S]*?)(?=^#{2,3} |^---$|(?![\s\S]))/gm)].map((m) => ({
    name: m[1]!,
    text: m[2]!,
  }));
  it('each flow has its steps, a link to the guide, and a place in the list at the top', () => {
    expect(flows.length).toBeGreaterThan(35);
    const list = page.slice(0, page.indexOf('## 1.'));
    expect(
      flows.filter((f) => !/^2\. /m.test(f.text) || !/\]\([a-z-]+(\/[a-z-]+)*\.md/.test(f.text)).map((f) => f.name),
    ).toEqual([]);
    expect([...list.matchAll(/\]\(#([a-z0-9-]+)\)/g)].map((m) => m[1])).toEqual(
      flows.map((f) =>
        f.name
          .toLowerCase()
          .replace(/[^a-z0-9 -]/g, '')
          .replaceAll(' ', '-'),
      ),
    );
  });
  it('no guide is left out', () =>
    expect(files.filter((f) => f.startsWith('docs/guides/') && !page.includes(f.slice('docs/'.length)))).toEqual([]));
  it('every guide the changelog points to for a feature is there', () => {
    const wanted = [...read('CHANGELOG.md').matchAll(/\]\(docs\/(guides\/[a-z-]+\.md)/g)].map((m) => m[1]!);
    expect(wanted.length).toBeGreaterThan(10);
    expect(wanted.filter((g) => !page.includes(g))).toEqual([]);
  });
});

describe('Configuration', () => {
  const page = read('docs/configuration.md');
  it('describes every setting of the control plane', () =>
    expect(SETTINGS.filter((s) => !page.includes(`\`${s}\``))).toEqual([]));
  it('describes every setting in .env.example', () => {
    const names = [...read('infra/single-server/.env.example').matchAll(/^([A-Z_0-9]+)=/gm)]
      .map((m) => m[1]!)
      .filter((n) => !['DNB_VERSION', 'ACME_EMAIL', 'POSTGRES_PASSWORD', 'BACKUP_MAX_AGE_HOURS'].includes(n));
    expect(names.filter((n) => !page.includes(n))).toEqual([]);
    for (const n of ['DNB_VERSION', 'ACME_EMAIL', 'POSTGRES_PASSWORD'])
      expect(read('docs/install.md') + read('docs/operations.md')).toContain(n);
  });
});

describe('what app owners copy', () => {
  const guide = 'docs/guides/application-owners.md';
  let h: Harness;
  let request: { headers: Record<string, string>; method: string; url: string };
  let secret: string;
  beforeAll(async () => {
    h = await createHarness();
    const c = new FakeConnector(h.app);
    await c.register(h.enrollmentToken);
    await c.heartbeat();
    c.start();
    const admin = new Client(h.app);
    await admin.login('admin');
    secret = (await admin.post('/api/apps/app_gitlab/rotate-secret')).body.signingSecret;
    const alice = new Client(h.app);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await alice.openApp('app_gitlab', '/a%20b?x=1&y=ü');
    c.stop();
    const job = c.served.at(-1)!;
    request = {
      method: 'GET',
      url: job.path!,
      headers: Object.fromEntries(Object.entries(job.headers!).map(([k, v]) => [k.toLowerCase(), v])),
    };
  });
  afterAll(async () => {
    await h?.close();
  });

  it('the Node.js check accepts a real request and refuses a changed one', async () => {
    const { verifyDnb } = (await import(`data:text/javascript,${encodeURIComponent(block(guide, 'js'))}`)) as {
      verifyDnb: (r: typeof request, body: string, secret: string) => { email: string; groups: string[] } | null;
    };
    expect(verifyDnb(request, '', secret)).toMatchObject({
      principal: 'user',
      email: 'alice@demo.dnb.local',
      groups: expect.arrayContaining(['Engineering']),
    });
    expect(
      verifyDnb(
        { ...request, headers: { ...request.headers, 'x-dnb-user-email': 'admin@demo.dnb.local' } },
        '',
        secret,
      ),
    ).toBeNull();
    expect(verifyDnb({ ...request, url: '/other' }, '', secret)).toBeNull();
    expect(verifyDnb(request, '', 'wrong')).toBeNull();
  });

  it('the Python check does the same', () => {
    const run = (r: typeof request) =>
      spawnSync(
        '/usr/bin/python3',
        [
          '-I',
          '-c',
          `${block(guide, 'python')}
import json, sys
d = json.load(sys.stdin)
class H(dict):
    def get(self, k, default=None): return super().get(k.lower(), default)
class R: headers = H(d['headers']); method = d['method']; environ = {'RAW_URI': d['url']}; get_data = lambda self: b''
print(json.dumps(verify_dnb(R(), d['secret'].encode())))`,
        ],
        { input: JSON.stringify({ ...r, secret }), encoding: 'utf8' },
      );
    const good = run(request);
    expect(good.stderr).toBe('');
    expect(JSON.parse(good.stdout)).toMatchObject({
      email: 'alice@demo.dnb.local',
      groups: expect.arrayContaining(['Engineering']),
    });
    expect(JSON.parse(run({ ...request, url: '/other' }).stdout)).toBeNull();
  });
});

describe('what administrators and operators copy', () => {
  const OP = 'op_'.padEnd(48, 'd');
  let h: Harness;
  let admin: Client;
  let base = '';
  beforeAll(async () => {
    process.env.DNB_PLATFORM_TOKEN = OP;
    h = await createHarness();
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    base = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
    admin = new Client(h.app);
    await admin.login('admin');
  });
  afterAll(async () => {
    delete process.env.DNB_PLATFORM_TOKEN;
    await h?.close();
  });
  /** A shell command from a page, exactly as printed, against this server. */
  const sh = (script: string, env: Record<string, string> = {}) =>
    new Promise<string>((done, fail) => {
      execFile(
        '/usr/bin/bash',
        ['-euo', 'pipefail', '-c', script.replaceAll('https://access.example.com', base)],
        { env: { ...process.env, URL: base, AUTH: `Authorization: Bearer ${OP}`, ...env } },
        (e, out, err) => (e ? fail(new Error(`${e.message}\n${err}`)) : done(out)),
      );
    });
  /** The code blocks of a page that hold this text. */
  const blocks = (f: string, holds: string) =>
    [...read(f).matchAll(/^ *```\w*\n([\s\S]*?)^ *```/gm)]
      .map((m) => m[1]!.replace(/^ {3}/gm, ''))
      .filter((b) => b.includes(holds));

  it('every sentence shown as a rule is understood completely', async () => {
    const said = new Set(
      files
        .filter((f) => f.startsWith('docs/guides') || /^(README|docs\/[\w-]+)\.md$/.test(f))
        .flatMap((f) => [...read(f).matchAll(/[*`"]((?:Allow|Block) [A-Z][^*`"\n<]{10,140})[*`"]/g)].map((m) => m[1]!)),
    );
    expect(said.size).toBeGreaterThan(5);
    // Names that only the example has.
    for (const name of ['Pilot', 'Support']) expect((await admin.post('/api/groups', { name })).status).toBe(201);
    for (const [name, publicAlias] of [
      ['Wiki', 'wiki2'],
      ['Tickets', 'tickets'],
    ])
      expect(
        (
          await admin.post('/api/apps', {
            name,
            publicAlias,
            appType: 'web',
            internalHost: 'x.corp',
            internalPort: 443,
            connectorGroupId: 'cg_hq',
          })
        ).status,
      ).toBe(201);
    for (const text of said) {
      const r = await admin.post('/api/policies/parse', { text });
      expect(r.status, text).toBe(200);
      expect(r.body, text).toMatchObject({
        draft: expect.objectContaining({ effect: text.startsWith('Allow') ? 'allow' : 'deny' }),
        warnings: [],
      });
    }
  });

  it('the policies of the reference are accepted', async () => {
    const page = read('docs/policy-model.md');
    const agent = (await admin.post('/api/agents', { name: 'Copilot' })).body.id as string;
    let n = 0;
    for (const [, lang, body] of page.matchAll(/```(jsonc?)\n([\s\S]*?)```/g)) {
      const policy = JSON.parse(
        (lang === 'jsonc' ? body!.replace(/\/\/[^\n]*/g, '') : body!)
          .replace('agt_…', agent)
          .replace('app_tickets', 'app_gitlab'),
      ) as { name: string };
      n++;
      const r = await admin.post('/api/policies', policy);
      expect(r.status, `${policy.name}: ${r.text}`).toBe(201);
    }
    expect(n).toBeGreaterThan(3);
  });

  it('the webhook script marks a computer as managed', async () => {
    const i = (await admin.post('/api/integrations', { name: 'Jamf', kind: 'mdm' })).body as {
      id: string;
      secret: string;
    };
    const [script] = blocks('docs/guides/devices.md', 'INTEGRATION_SECRET');
    const serial = /"serialNumber":"([^"]+)"/.exec(script!)![1]!;
    await h.db
      .query(
        `UPDATE devices SET mdm_serial = $1, managed = false WHERE id = 'dev_erin_laptop' OR id = (SELECT id FROM devices WHERE NOT managed ORDER BY id LIMIT 1)`,
        [serial],
      )
      .catch(() => undefined);
    const before = await h.db.one<{ id: string; managed: boolean }>(
      `SELECT id, managed FROM devices WHERE mdm_serial = $1`,
      [serial],
    );
    expect(before?.managed).toBe(false);
    const out = await sh(script!, { INTEGRATION_ID: i.id, INTEGRATION_SECRET: i.secret });
    expect(await h.db.one(`SELECT managed FROM devices WHERE id = $1`, [before!.id]), out).toEqual({ managed: true });
  });

  it("the operator's commands: add an organization, recover access, switch the second administrator off", async () => {
    const [add] = blocks('docs/multiple-organizations.md', '"adminEmail"');
    const made = JSON.parse(await sh(add!)) as { id: string; adminInviteUrl: string; loginUrl: string };
    expect(made.adminInviteUrl).toContain('token=');
    expect(made.loginUrl).toContain('?org=acme');
    const [recover] = blocks('docs/multiple-organizations.md', 'admin-invite');
    expect(await sh(recover!.replace('<id>', made.id))).toMatch(/nviteUrl/);
    const [off] = blocks('docs/roles.md', 'fourEyes');
    await h.db.query(`UPDATE tenants SET settings = settings || '{"fourEyes":true}' WHERE id = $1`, [made.id]);
    await sh(off!.replace('<id>', made.id));
    expect(await h.db.one(`SELECT settings->'fourEyes' AS f FROM tenants WHERE id = $1`, [made.id])).toEqual({
      f: false,
    });
    const [kek] = blocks('docs/operations.md', 'rotate-kek');
    expect(await sh(kek!)).toContain('kek_id');
    const pem = blocks('docs/guides/devices.md', 'device-cas.pem')[0]!.split('\n')[0]!.replace(' > ca.crt', '');
    expect((await sh(pem, { DNB_PLATFORM_TOKEN: OP })).match(/BEGIN CERTIFICATE/g)).toHaveLength(2); // the new one's, too, before its first computer
  });
});

it.each([
  ['one server', 'docs/install.md', 0],
  ['Kubernetes', 'docs/install-kubernetes.md', 2],
])('the installation guide for %s names the version of this release', (_n, page, more) => {
  const versions = [...read(page).matchAll(/(?:--branch v|:)(\d+\.\d+\.\d+)/g)].map((m) => m[1]);
  expect(versions.length).toBeGreaterThan(more);
  expect(new Set(versions)).toEqual(new Set([VERSION]));
});

it('every installation file and program names the version of this release', () => {
  const at: [string, RegExp][] = [
    ['infra/single-server/.env.example', /^DNB_VERSION=(\S+)/gm],
    ['infra/single-server/docker-compose.yml', /DNB_VERSION:-([\d.]+)/g],
    ['infra/connector-docker/docker-compose.yml', /DNB_VERSION:-([\d.]+)/g],
    ...['connector', 'control-plane', 'restore'].map((f): [string, RegExp] => [
      `infra/kubernetes/${f}.yaml`,
      /ghcr\.io\/\S+:(\S+)/g,
    ]),
    ...['platform', 'connector'].map((c): [string, RegExp] => [
      `infra/helm/dnb-${c}/Chart.yaml`,
      /[vV]ersion: "?([\d.]+)/g,
    ]),
    ['apps/api/src/routes/connectors.ts', /dnb-connector:([\d.]+)/g],
    ['apps/agent/src/agent.ts', /AGENT_VERSION = '([^']+)'/g],
    ['apps/connector/src/connector.ts', /export const VERSION = '([^']+)'/g],
  ];
  for (const [file, re] of at) {
    const found = [...read(file).matchAll(re)].map((m) => m[1]);
    expect(found.length, file).toBeGreaterThan(0);
    expect(new Set(found), file).toEqual(new Set([VERSION]));
  }
});

it('the pictures are used, and no page shows one that is missing', () => {
  const all = files.map(read).join('\n');
  expect(readdirSync('docs/images').filter((f) => !all.includes(`images/${f}`))).toEqual([]);
});
