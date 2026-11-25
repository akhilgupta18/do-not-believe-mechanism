/**
 * Review 5 — tenancy / data / ops proofs of concept for NEW findings (TO5-n). Each test asserts the
 * VULNERABLE / broken behaviour and passes while the bug exists.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createHarness, type Harness } from '../helpers/harness.ts';
import { createDb, migrate } from '../../apps/api/src/db/index.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { Keyring, LocalKeyProvider } from '../../apps/api/src/services/keys.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';
import { auditStreamSweep } from '../../apps/api/src/services/auditStream.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let srv: Server; let srvUrl = ''; const seen: IncomingHttpHeaders[] = [];
beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true });
  srv = createServer((req, res) => { seen.push(req.headers); req.resume(); req.on('end', () => { res.statusCode = 200; res.end('ok'); }); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  srvUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
});
afterAll(async () => { srv?.close(); await h?.close(); });

describe('TO5-1 the default-partition rescue in dnb_audit_partition (migration 022) always fails', () => {
  it('ATTACH refuses the rescued table (CHECK constraint not copied by LIKE … INCLUDING DEFAULTS)', async () => {
    const m = new Date(); m.setUTCMonth(m.getUTCMonth() + 9, 15);
    await asOwner(h.db, (t) => t.query(`INSERT INTO audit_events (id, tenant_id, occurred_at, actor_type, action, result, prev_hash, hash) VALUES ('evt_r5_default', $1, $2, 'system', 'x', 'info', 'p', 'h')`, [T, m.toISOString()]));
    await expect(h.db.query(`SELECT dnb_audit_partition($1::date)`, [m.toISOString().slice(0, 10)])).rejects.toThrow(/child table is missing constraint/);
    // The month stays without a partition: its rows remain in the default partition, which retention never archives.
    expect((await h.db.one<{ p: string }>(`SELECT tableoid::regclass::text AS p FROM audit_events WHERE id = 'evt_r5_default'`))!.p).toBe('audit_events_default');
  });
});

describe('TO5-2 the rename breaks every existing installation (no upgrade path)', () => {
  it('data keys wrapped before the rename (AAD "zt-dek|…") can no longer be unwrapped', async () => {
    const kek = new LocalKeyProvider(h.config.encryptionKey);
    const t = await createTenant(h.db, { name: 'Legacy', slug: 'legacy-r5', adminEmail: 'x@legacy-r5.test', actor: 'poc' });
    const { wrapped, kekId } = await kek.wrap(randomBytes(32), `zt-dek|${t.tenantId}|1`); // what 1a09692 stored
    await h.db.query(`INSERT INTO data_keys (id, scope, tenant_id, version, wrapped_key, kek_id, status) VALUES ('dk_0123456789abcdef', $1, $1, 1, $2, $3, 'active')`, [t.tenantId, wrapped, kekId]);
    await expect(new Keyring(h.db, kek, h.config.encryptionKey).encrypt(t.tenantId, 'integration.secret', 'x')).rejects.toThrow(/auth|unable|decrypt/i);
  });

  it('a database migrated by the pre-rename release gets no migration, no dnb_app role and zt.* policies', async () => {
    const db = await createDb({});
    try {
      const files = execFileSync('git', ['ls-tree', '--name-only', '1a09692', 'apps/api/src/db/migrations/'], { encoding: 'utf8' }).trim().split('\n');
      await db.exec(`CREATE TABLE schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
      for (const f of files) {
        const sql = execFileSync('git', ['show', `1a09692:${f}`], { encoding: 'utf8' });
        await db.tx(async (t) => { await t.query(`SELECT set_config('zt.bypass', 'on', true)`); await t.exec(sql); await t.query('INSERT INTO schema_migrations(name) VALUES ($1)', [f.split('/').pop()]); });
      }
      expect(await migrate(db)).toEqual([]); // nothing to apply: the edited-in-place migrations never run again
      expect(await db.enableRls()).toBe(false); // SET ROLE dnb_app: role does not exist → production refuses to start
      const pol = await db.one<{ q: string }>(`SELECT qual AS q FROM pg_policies WHERE tablename = 'users'`);
      expect(pol!.q).toMatch(/zt\.bypass/); // the app now sets dnb.bypass / dnb.tenant_id: every scoped query would see nothing
      expect(await db.one(`SELECT 1 FROM pg_proc WHERE proname = 'dnb_audit_partition'`)).toBeUndefined(); // partition upkeep calls a missing function
    } finally { await db.close(); }
  }, 120_000);
});

describe('TO5-3 one crypto-shredded tenant stops SIEM streaming for every tenant', () => {
  it('auditStreamSweep throws on the shredded tenant\'s sink before reaching anyone else\'s', async () => {
    const keys = h.app.deps.keys;
    const x = await createTenant(h.db, { name: 'Gone', slug: 'gone-r5', adminEmail: 'x@gone-r5.test', actor: 'poc' });
    await h.db.query(`INSERT INTO audit_sinks (id, tenant_id, name, url, format, signing_secret_enc, next_attempt_at) VALUES ('sink_r5_gone', $1, 'gone', 'https://siem.gone.test', 'json', $2, now() - interval '1 hour')`,
      [x.tenantId, await keys.encrypt(x.tenantId, 'audit_sink.signing_secret', 's')]);
    await h.db.query(`INSERT INTO audit_sinks (id, tenant_id, name, url, format, signing_secret_enc, next_attempt_at) VALUES ('sink_r5_demo', $1, 'demo', $2, 'json', $3, now() - interval '1 minute')`,
      [T, `${srvUrl}/demo`, await keys.encrypt(T, 'audit_sink.signing_secret', 's')]);
    await h.db.query(`UPDATE tenants SET status = 'suspended' WHERE id = $1`, [x.tenantId]);
    await keys.cryptoShred(x.tenantId);
    const before = seen.length;
    for (let i = 0; i < 3; i++) await expect(auditStreamSweep(h.app.deps)).rejects.toThrow(/destroyed/);
    expect(seen.length).toBe(before); // the demo tenant's SIEM never receives anything, every 5 s, forever
    expect((await h.db.one<{ c: string }>(`SELECT cursor_seq::text AS c FROM audit_sinks WHERE id = 'sink_r5_demo'`))!.c).toBe('0');
  });
});
