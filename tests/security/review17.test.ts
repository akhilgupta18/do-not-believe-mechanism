/**
 * Review 2026-12-17: installation-wide state only for the organization that runs the installation, `/readyz` says
 * little to strangers, and the API docs page runs only its own scripts.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { backupStateSweep } from '../../apps/api/src/services/alerts.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
beforeAll(async () => {
  h = await createHarness({ backupMaxAgeHours: 26 });
  admin = new Client(h.app);
  await admin.login('admin');
  await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_host17', 'Hosting operator', 'host17')`);
});
afterAll(async () => {
  await h?.close();
});

const sees = async () => {
  const score = (await admin.get('/api/security/score')).body as { checks: { key: string }[] };
  const overview = (await admin.get('/api/overview')).body as { backup: unknown; updates: unknown };
  return {
    score: score.checks.some((c) => c.key === 'backups'),
    backup: overview.backup !== null,
    updates: overview.updates !== null,
  };
};

describe('installation-wide state (backups, the running version)', () => {
  it("the first organization's super admins see it, unless another organization runs the installation", async () => {
    expect(await sees()).toEqual({ score: true, backup: true, updates: true }); // the demo organization came first
    h.config.operatorTenant = 'host17';
    try {
      expect(await sees()).toEqual({ score: false, backup: false, updates: false }); // a customer of a hosted install
      // Backup state changes are told to the operator's organization only.
      await asOwner(h.db, (t) =>
        t.query(
          `INSERT INTO backup_runs (started_at, finished_at, ok, error) VALUES (now() - interval '1 minute', now(), false, 'disk full')`,
        ),
      );
      expect(await backupStateSweep({ ...h.app.deps, config: h.config })).toBe('failed');
      const where = await h.db.query<{ tenant_id: string }>(
        `SELECT DISTINCT tenant_id FROM audit_events WHERE action LIKE 'backup.%'`,
      );
      expect(where.map((r) => r.tenant_id)).toEqual(['tnt_host17']);
    } finally {
      h.config.operatorTenant = null;
    }
  });
});

describe('/readyz', () => {
  it('tells strangers only that it is ready; direct in-cluster callers also get the database and migrations', async () => {
    const inside = (await h.app.inject({ method: 'GET', url: '/readyz', remoteAddress: '10.0.0.7' })).json();
    expect(inside).toMatchObject({ status: 'ready', migrations: expect.any(Number) });
    for (const r of [
      await h.app.inject({ method: 'GET', url: '/readyz', remoteAddress: '203.0.113.9' }),
      await h.app.inject({
        method: 'GET',
        url: '/readyz',
        remoteAddress: '10.0.0.7',
        headers: { 'x-forwarded-for': '203.0.113.9' },
      }),
    ]) {
      expect(r.json()).toEqual({ status: 'ready' });
    }
  });
});

describe('/api/docs', () => {
  it("runs only the scripts it names, with this answer's nonce: not any script the CDN serves", async () => {
    const r = await h.app.inject({ method: 'GET', url: '/api/docs' });
    const csp = String(r.headers['content-security-policy']);
    const scriptSrc = /script-src ([^;]*)/.exec(csp)![1]!;
    expect(scriptSrc).toMatch(/^'nonce-[A-Za-z0-9+/=]+'$/);
    const nonce = /'nonce-([^']+)'/.exec(scriptSrc)![1]!;
    const scripts = r.body.match(/<script[^>]*>/gi) ?? [];
    expect(scripts.length).toBe(2);
    for (const s of scripts) expect(s).toContain(`nonce="${nonce}"`);
  });
});
