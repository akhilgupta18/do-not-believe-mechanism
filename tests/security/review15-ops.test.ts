/**
 * Step 6 of the 2026-12-15 review: docs and operations. Isolated (restricted) access must not save files to an
 * unmanaged device, whether the app marks them as attachments or serves them inline.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { isolatedFile } from '../../apps/api/src/services/proxy/rules.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

const files: Record<string, Record<string, string>> = {
  '/': { 'content-type': 'text/html' },
  '/app.js': { 'content-type': 'text/javascript' },
  '/api/data': { 'content-type': 'application/json; charset=utf-8' },
  '/logo.png': { 'content-type': 'image/png' },
  '/report.pdf': { 'content-type': 'application/pdf' },
  '/export.zip': { 'content-type': 'application/zip' },
  '/blob': { 'content-type': 'application/octet-stream' },
  '/notes.txt': { 'content-type': 'text/plain', 'content-disposition': 'attachment; filename="notes.txt"' },
};

let h: Harness;
let fc: FakeConnector;
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  fc = new FakeConnector(h.app, (job) => ({
    ok: true,
    status: 200,
    headers: files[job.path] ?? { 'content-type': 'text/html' },
    body: 'x',
  }));
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

describe('isolated access blocks file downloads', () => {
  it('pages and what they need still load; files are refused, inline or not', async () => {
    const c = new Client(h.app);
    await c.login('erin');
    await c.post('/api/portal/devices/dev_erin_pc/use-demo');
    const { launch } = await c.openApp('app_wiki');
    expect(launch.body.decision.outcome).toBe('BROWSER_ISOLATION');
    for (const path of ['/', '/app.js', '/api/data', '/logo.png']) {
      const r = await c.appReq('wiki', 'GET', path);
      expect(r.status, path).toBe(200);
      expect(r.headers['cache-control'], path).toBe('no-store');
    }
    for (const path of ['/report.pdf', '/export.zip', '/blob', '/notes.txt']) {
      const r = await c.appReq('wiki', 'GET', path);
      expect(r.status, path).toBe(403);
      expect(r.text, path).toContain('Downloads are blocked');
    }
  });

  it('full access downloads normally', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await c.openApp('app_wiki');
    expect((await c.appReq('wiki', 'GET', '/report.pdf')).status).toBe(200);
  });

  it('the rule itself', () => {
    expect(isolatedFile({ 'content-type': 'application/vnd.api+json' })).toBe(false);
    expect(isolatedFile({ 'content-type': 'application/manifest+json' })).toBe(false);
    expect(isolatedFile({ 'content-type': 'image/svg+xml' })).toBe(false);
    expect(isolatedFile({ 'content-type': 'APPLICATION/VND.OPENXMLFORMATS-OFFICEDOCUMENT.SPREADSHEETML.SHEET' })).toBe(
      true,
    );
    expect(isolatedFile({ 'content-type': 'text/csv', 'content-disposition': 'Attachment' })).toBe(true);
    expect(isolatedFile({})).toBe(false);
  });
});

describe('deployment files', () => {
  const read = (p: string) => readFileSync(join(__dirname, '../..', p), 'utf8');
  it('the Helm chart limits what API pods reach, as the plain manifest does; only the proxy pods of its gateway reach them', () => {
    const tpl = read('infra/helm/dnb-platform/templates/deployment.yaml');
    expect(tpl).toMatch(/policyTypes: \[Ingress, Egress\]/);
    expect(tpl).toMatch(/egress:[\s\S]*port: 5432[\s\S]*port: 443/);
    expect(tpl).toMatch(
      /ingressNamespace[^\n]*\n[^\n]*if[^\n]*\n\s+podSelector: \{ matchLabels: \{\{ toJson \.Values\.networkPolicy\.ingressPodLabels/,
    );
    // Without labels of one's own: the proxy pods of this very Gateway, not everything in Envoy Gateway's namespace.
    expect(tpl).toMatch(
      /else \}\}\s+podSelector: \{ matchLabels: \{ gateway\.envoyproxy\.io\/owning-gateway-name: \{\{ \.Release\.Name \}\}-api, gateway\.envoyproxy\.io\/owning-gateway-namespace: \{\{ \.Release\.Namespace \}\} \}/,
    );
    expect(read('infra/kubernetes/control-plane.yaml')).toMatch(
      /envoy-gateway-system \} \}, podSelector: \{ matchLabels: \{ gateway\.envoyproxy\.io\/owning-gateway-name: dnb-api, gateway\.envoyproxy\.io\/owning-gateway-namespace: do-not-believe \}/,
    );
  });
  it('base images are pinned by digest', () => {
    for (const f of [
      'infra/docker/api.Dockerfile',
      'infra/docker/connector.Dockerfile',
      'infra/docker/backup.Dockerfile',
    ]) {
      for (const line of read(f)
        .split('\n')
        .filter((l) => /^FROM /.test(l) && !/^FROM \w+ AS /.test(l)))
        expect(line, f).toMatch(/@sha256:[0-9a-f]{64}/);
    }
    for (const f of ['infra/single-server/docker-compose.yml', 'docker-compose.yml']) {
      for (const line of read(f)
        .split('\n')
        .filter((l) => /^\s+image: [a-z]/.test(l)))
        expect(line, f).toMatch(/@sha256:[0-9a-f]{64}/);
    }
  });
  it('test files stay out of the images', () => {
    const ignore = read('.dockerignore')
      .split('\n')
      .map((l) => l.trim());
    expect(ignore).toEqual(expect.arrayContaining(['**/*.test.ts', '**/*.test.tsx', 'tests']));
  });
});
