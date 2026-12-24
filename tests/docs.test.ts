import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { VERSION } from '../apps/api/src/lib/version.ts';
import { SETTINGS } from '../apps/api/src/services/diagnostics.ts';
import { Client, createHarness, FakeConnector, type Harness } from './helpers/harness.ts';

/** The documentation stays true: links lead somewhere, every setting is described, and the code people copy works. */
const root = resolve('.');
const files = execFileSync('/usr/bin/git', ['ls-files', '--cached', '--others', '--exclude-standard', '*.md'], { encoding: 'utf8' }).split('\n').filter((f) => f && existsSync(f));
const read = (f: string) => readFileSync(f, 'utf8');
const withoutCode = (s: string) => s.replace(/```[\s\S]*?```/g, '').replace(/`[^`\n]*`/g, '');
/** The anchors GitHub gives the headings of a page. */
const anchors = (f: string) => new Set([...read(f).replace(/```[\s\S]*?```/g, '').matchAll(/^#{1,6} (.+)$/gm)].map((m) => m[1]!.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[`*]/g, '').trim().toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replace(/\s/g, '-')));
const block = (f: string, language: string) => new RegExp(`\`\`\`${language}\\n([\\s\\S]*?)\`\`\``).exec(read(f))![1]!;

describe('links', () => {
  it.each(files)('%s', (f) => {
    const broken: string[] = [];
    for (const [, target] of withoutCode(read(f)).matchAll(/\]\(([^)\s]+)\)/g)) {
      if (/^(https?:|mailto:)/.test(target!)) continue;
      const [path, anchor] = target!.split('#') as [string, string | undefined]; const to = path ? join(dirname(f), path) : f;
      if (!existsSync(to)) broken.push(target!); else if (anchor && to.endsWith('.md') && !anchors(to).has(anchor)) broken.push(target!);
    }
    expect(broken).toEqual([]);
  });

  it('what the software and the deployment files refer to exists', () => {
    const broken: string[] = []; let n = 0;
    for (const f of execFileSync('/usr/bin/git', ['grep', '-lE', 'docs/[a-zA-Z/-]+\\.md', '--', ':!*.md', ':!.gitignore', ':!tests/docs.test.ts'], { encoding: 'utf8' }).split('\n').filter(Boolean)) {
      for (const [ref, path, anchor] of read(f).matchAll(/(docs\/[a-zA-Z/-]+\.md)(?:#([a-z0-9-]+))?/g)) { n++; if (!existsSync(path!) || (anchor && !anchors(path!).has(anchor))) broken.push(`${f}: ${ref}`); }
    }
    expect(broken).toEqual([]); expect(n).toBeGreaterThan(20);
  });

  it('every page can be reached from the README', () => {
    const seen = new Set<string>(); const queue = ['README.md'];
    while (queue.length) {
      const f = queue.pop()!; if (seen.has(f)) continue; seen.add(f);
      for (const [, t] of withoutCode(read(f)).matchAll(/\]\(([^)\s#]+)/g)) { const to = /^https?:/.test(t!) ? '' : relative(root, join(root, dirname(f), t!)); if (to.endsWith('.md') && existsSync(to)) queue.push(to); }
    }
    expect(files.filter((f) => f.startsWith('docs/') && !seen.has(f))).toEqual([]);
  });
});

describe('Configuration', () => {
  const page = read('docs/configuration.md');
  it('describes every setting of the control plane', () => expect(SETTINGS.filter((s) => !page.includes(`\`${s}\``))).toEqual([]));
  it('describes every setting in .env.example', () => {
    const names = [...read('infra/single-server/.env.example').matchAll(/^([A-Z_0-9]+)=/gm)].map((m) => m[1]!).filter((n) => !['DNB_VERSION', 'ACME_EMAIL', 'POSTGRES_PASSWORD', 'BACKUP_MAX_AGE_HOURS'].includes(n));
    expect(names.filter((n) => !page.includes(n))).toEqual([]);
    for (const n of ['DNB_VERSION', 'ACME_EMAIL', 'POSTGRES_PASSWORD']) expect(read('docs/install.md') + read('docs/operations.md')).toContain(n);
  });
});

describe('what app owners copy', () => {
  const guide = 'docs/guides/application-owners.md'; let h: Harness; let request: { headers: Record<string, string>; method: string; url: string }; let secret: string;
  beforeAll(async () => {
    h = await createHarness(); const c = new FakeConnector(h.app); await c.register(h.enrollmentToken); await c.heartbeat(); c.start();
    const admin = new Client(h.app); await admin.login('admin'); secret = (await admin.post('/api/apps/app_gitlab/rotate-secret')).body.signingSecret;
    const alice = new Client(h.app); await alice.login('alice'); await alice.post('/api/portal/devices/dev_alice_mbp/use-demo'); await alice.openApp('app_gitlab', '/a%20b?x=1&y=ü');
    c.stop(); const job = c.served.at(-1)!;
    request = { method: 'GET', url: job.path!, headers: Object.fromEntries(Object.entries(job.headers!).map(([k, v]) => [k.toLowerCase(), v])) };
  });
  afterAll(async () => { await h?.close(); });

  it('the Node.js check accepts a real request and refuses a changed one', async () => {
    const { verifyDnb } = await import(`data:text/javascript,${encodeURIComponent(block(guide, 'js'))}`) as { verifyDnb: (r: typeof request, body: string, secret: string) => { email: string; groups: string[] } | null };
    expect(verifyDnb(request, '', secret)).toMatchObject({ principal: 'user', email: 'alice@demo.dnb.local', groups: expect.arrayContaining(['Engineering']) });
    expect(verifyDnb({ ...request, headers: { ...request.headers, 'x-dnb-user-email': 'admin@demo.dnb.local' } }, '', secret)).toBeNull();
    expect(verifyDnb({ ...request, url: '/other' }, '', secret)).toBeNull(); expect(verifyDnb(request, '', 'wrong')).toBeNull();
  });

  it('the Python check does the same', () => {
    const run = (r: typeof request) => spawnSync('/usr/bin/python3', ['-I', '-c', `${block(guide, 'python')}
import json, sys
d = json.load(sys.stdin)
class H(dict):
    def get(self, k, default=None): return super().get(k.lower(), default)
class R: headers = H(d['headers']); method = d['method']; environ = {'RAW_URI': d['url']}; get_data = lambda self: b''
print(json.dumps(verify_dnb(R(), d['secret'].encode())))`], { input: JSON.stringify({ ...r, secret }), encoding: 'utf8' });
    const good = run(request); expect(good.stderr).toBe(''); expect(JSON.parse(good.stdout)).toMatchObject({ email: 'alice@demo.dnb.local', groups: expect.arrayContaining(['Engineering']) });
    expect(JSON.parse(run({ ...request, url: '/other' }).stdout)).toBeNull();
  });
});

it.each([['one server', 'docs/install.md', 0], ['Kubernetes', 'docs/install-kubernetes.md', 2]])('the installation guide for %s names the version of this release', (_n, page, more) => {
  const versions = [...read(page).matchAll(/(?:--branch v|:)(\d+\.\d+\.\d+)/g)].map((m) => m[1]);
  expect(versions.length).toBeGreaterThan(more); expect(new Set(versions)).toEqual(new Set([VERSION]));
});

it('every installation file and program names the version of this release', () => {
  const at: [string, RegExp][] = [['infra/single-server/.env.example', /^DNB_VERSION=(\S+)/gm], ['infra/single-server/docker-compose.yml', /DNB_VERSION:-([\d.]+)/g], ['infra/connector-docker/docker-compose.yml', /DNB_VERSION:-([\d.]+)/g],
    ...['connector', 'control-plane', 'restore'].map((f): [string, RegExp] => [`infra/kubernetes/${f}.yaml`, /ghcr\.io\/\S+:(\S+)/g]), ...['platform', 'connector'].map((c): [string, RegExp] => [`infra/helm/dnb-${c}/Chart.yaml`, /[vV]ersion: "?([\d.]+)/g]),
    ['apps/api/src/routes/connectors.ts', /dnb-connector:([\d.]+)/g], ['apps/agent/src/agent.ts', /AGENT_VERSION = '([^']+)'/g], ['apps/connector/src/connector.ts', /export const VERSION = '([^']+)'/g]];
  for (const [file, re] of at) { const found = [...read(file).matchAll(re)].map((m) => m[1]); expect(found.length, file).toBeGreaterThan(0); expect(new Set(found), file).toEqual(new Set([VERSION])); }
});

it('the pictures are used, and no page shows one that is missing', () => {
  const all = files.map(read).join('\n'); expect(readdirSync('docs/images').filter((f) => !all.includes(`images/${f}`))).toEqual([]);
});
