import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import { createHmac } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { anchorChains, auditStreamSweep } from '../../apps/api/src/services/auditStream.ts';

let h: Harness;
let receiver: Server;
let url = '';
let mode: 'ok' | 'fail' = 'ok';
const received: { headers: Record<string, string | string[] | undefined>; body: string }[] = [];

beforeAll(async () => {
  receiver = createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      if (mode === 'fail') {
        res.statusCode = 503;
        return res.end('SIEM down');
      }
      received.push({ headers: req.headers, body });
      res.statusCode = 200;
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((r) => receiver.listen(0, '127.0.0.1', () => r()));
  url = `http://127.0.0.1:${(receiver.address() as AddressInfo).port}/ingest`;
  h = await createHarness({ allowPrivateIdpUrls: true });
});
afterAll(async () => {
  receiver?.close();
  await h?.close();
});

const verify = (secret: string, r: (typeof received)[number]) =>
  r.headers['x-dnb-signature'] ===
  'v1=' + createHmac('sha256', secret).update(`${r.headers['x-dnb-timestamp']}.${r.body}`).digest('hex');
const seqsOf = (r: (typeof received)[number]) =>
  (JSON.parse(r.body) as { events: { seq: number }[] }).events.map((e) => e.seq);

describe('audit streaming to SIEM destinations', () => {
  let sinkId = '';
  let secret = '';

  it('creates a destination (secret shown once), signs every batch and delivers full history in order', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    const r = await a.post('/api/audit/sinks', {
      name: 'Splunk test',
      url,
      format: 'json',
      authHeader: 'Authorization: Splunk abc-token',
    });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    sinkId = r.body.id;
    secret = r.body.signingSecret;
    const list = await a.get('/api/audit/sinks');
    expect(JSON.stringify(list.body)).not.toContain(secret);
    expect(JSON.stringify(list.body)).not.toContain('abc-token');
    expect(list.body.items[0]).toMatchObject({ has_auth_header: true, lag: expect.any(Number) });
    expect(list.body.items[0].lag).toBeGreaterThan(10);

    await auditStreamSweep(h.app.deps);
    expect(received.length).toBeGreaterThan(0);
    for (const r2 of received) {
      expect(verify(secret, r2)).toBe(true);
      expect(r2.headers.authorization).toBe('Splunk abc-token');
    }
    const seqs = received.flatMap(seqsOf);
    const total = (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE tenant_id = 'tnt_demo0000000000000000000000000'`,
    ))!.n;
    expect(seqs.length).toBeGreaterThanOrEqual(total - 2); // events written during the sweep go next time
    expect([...seqs].sort((x, y) => x - y)).toEqual(seqs); // strictly ordered
    expect(new Set(seqs).size).toBe(seqs.length); // no duplicates
    const ev = JSON.parse(received[0]!.body).events[0];
    expect(ev).toHaveProperty('hash');
    expect(ev).toHaveProperty('prev_hash'); // SIEM can verify the chain itself
  });

  it('on failure: backs off, records the error, then resumes without gaps or duplicates', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    const before = received.flatMap(seqsOf).at(-1)!;
    mode = 'fail';
    await a.post('/api/groups', { name: 'Streamed while SIEM down' });
    await auditStreamSweep(h.app.deps);
    let s = (await a.get('/api/audit/sinks')).body.items[0];
    expect(s.failures).toBe(1);
    expect(s.last_error).toMatch(/HTTP 503/);
    expect(new Date(s.next_attempt_at).getTime()).toBeGreaterThan(Date.now());
    const failing = (await a.get('/api/audit?action=audit.sink_failing')).body.items;
    expect(failing).toHaveLength(1);
    mode = 'ok';
    received.length = 0;
    // Backoff: a normal sweep skips it; "flush" delivers now.
    await auditStreamSweep(h.app.deps);
    expect(received).toHaveLength(0);
    const f = await a.post(`/api/audit/sinks/${sinkId}/flush`);
    expect(f.body.delivered).toBeGreaterThan(0);
    const seqs = received.flatMap(seqsOf);
    expect(seqs[0]).toBe(before + 1); // resumes exactly after the last acknowledged event
    s = (await a.get('/api/audit/sinks')).body.items[0];
    expect(s).toMatchObject({ failures: 0, last_error: null });
    const names = (await a.get('/api/audit?action=audit.sink_')).body.items.map((e: any) => e.action);
    expect(names).toEqual(expect.arrayContaining(['audit.sink_failing', 'audit.sink_recovered']));
  });

  it('supports NDJSON and Splunk HEC formats and a test event that does not move the cursor', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    const nd = await a.post('/api/audit/sinks', { name: 'ndjson', url, format: 'ndjson', fromNow: true });
    const hec = await a.post('/api/audit/sinks', { name: 'hec', url, format: 'splunk_hec', fromNow: true });
    received.length = 0;
    const t = await a.post(`/api/audit/sinks/${hec.body.id}/test`);
    expect(t.body.ok).toBe(true);
    expect(JSON.parse(received[0]!.body)).toMatchObject({ sourcetype: 'dnb:audit', event: { action: 'audit.test' } });
    received.length = 0;
    await a.post('/api/groups', { name: 'Format check' });
    await a.post(`/api/audit/sinks/${nd.body.id}/flush`);
    const lines = received[0]!.body
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l));
    expect(lines.some((e) => e.action === 'group.created')).toBe(true);
    expect(received[0]!.headers['content-type']).toBe('application/x-ndjson');
  });

  it('pausing stops delivery; deleting removes the destination and its secrets', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    await a.patch(`/api/audit/sinks/${sinkId}`, { enabled: false });
    expect((await a.post(`/api/audit/sinks/${sinkId}/flush`)).status).toBe(400);
    expect((await a.del(`/api/audit/sinks/${sinkId}`)).status).toBe(200);
    const row = await h.db.one<{ signing_secret_enc: string; auth_header_enc: string | null }>(
      `SELECT signing_secret_enc, auth_header_enc FROM audit_sinks WHERE id = $1`,
      [sinkId],
    );
    expect(row).toMatchObject({ signing_secret_enc: '', auth_header_enc: null });
  });

  it('only admins with audit:write manage destinations; auditors can view', async () => {
    const d = new Client(h.app);
    await d.login('dave');
    expect((await d.get('/api/audit/sinks')).status).toBe(200);
    expect((await d.post('/api/audit/sinks', { name: 'x', url, format: 'json' })).status).toBe(403);
    const c = new Client(h.app);
    await c.login('carol');
    expect((await c.get('/api/audit/sinks')).status).toBe(403);
  });
});

describe('SSRF protection for destinations', () => {
  it('refuses private, loopback and metadata addresses outside dev overrides', async () => {
    const strict = await createHarness();
    try {
      const a = new Client(strict.app);
      await a.login('admin');
      for (const u of [
        'http://127.0.0.1:9/x',
        'https://169.254.169.254/latest',
        'https://10.0.0.5/ingest',
        'https://[::ffff:a9fe:a9fe]/',
      ]) {
        const r = await a.post('/api/audit/sinks', { name: 'bad', url: u, format: 'json' });
        expect(r.status, u).toBe(400);
      }
    } finally {
      await strict.close();
    }
  });
});

describe('hash-chain anchors', () => {
  it('anchors the chain head, skips idle tenants, and proves integrity against an external anchor', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    expect(await anchorChains(h.app.deps)).toBeGreaterThan(0);
    expect(await anchorChains(h.app.deps)).toBe(0); // nothing new since the last anchor
    const anchors = (await a.get('/api/audit/anchors')).body.items;
    const { seq, hash } = anchors[0].details as { seq: number; hash: string };
    const ok = await a.post('/api/audit/verify-anchor', { seq, hash });
    expect(ok.body).toMatchObject({ ok: true, chainOk: true, anchorMatches: true });
    const bad = await a.post('/api/audit/verify-anchor', { seq, hash: 'f'.repeat(64) });
    expect(bad.body).toMatchObject({ ok: false, anchorMatches: false });
    expect(bad.body.message).toMatch(/rewritten/);
    const missing = await a.post('/api/audit/verify-anchor', { seq: 99_999_999, hash });
    expect(missing.body.message).toMatch(/No event exists/);
  });

  it('detects a consistent rewrite of the whole chain by a database superuser', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    await anchorChains(h.app.deps);
    const anchor = (await a.get('/api/audit/anchors')).body.items[0].details as { seq: number; hash: string };
    // The application's own database role (dnb_app, row-level security) cannot even disable the trigger.
    await expect(h.db.exec(`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`)).rejects.toThrow(
      /owner|permission/i,
    );
    // Simulate an insider with the owner's (or a superuser's) rights who disables the trigger, rewrites history *and*
    // re-hashes the chain. The app role itself can't: RESET ROLE leaves it where it logged in (rls.test.ts).
    await h.db.ownerTx(async (t) => {
      await t.exec(`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`);
      await t.query(
        `UPDATE audit_events SET reason = 'nothing to see here', hash = md5(hash) || md5(hash) WHERE seq = $1`,
        [anchor.seq],
      );
      await t.exec(`ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_update`);
    });
    const r = await a.post('/api/audit/verify-anchor', anchor);
    expect(r.body).toMatchObject({ ok: false, anchorMatches: false });
  });
});

describe('delivery leases (review 5)', () => {
  it('a run that lost its lease stops, and a stale run can never move the cursor backwards', async () => {
    const { deliverSink } = await import('../../apps/api/src/services/auditStream.ts');
    const a = new Client(h.app);
    await a.login('admin');
    const s = await a.post('/api/audit/sinks', { name: 'Lease test', url, format: 'ndjson', fromNow: false });
    const row = async () =>
      (await h.db.one<Record<string, unknown> & { cursor_seq: string }>(`SELECT * FROM audit_sinks WHERE id = $1`, [
        s.body.id,
      ]))!;
    mode = 'ok';
    // More than two batches: a run without the lease must stop after the first one.
    await h.app.deps.audit.recordMany(
      Array.from({ length: 1100 }, (_, i) => ({
        tenantId: 'tnt_demo0000000000000000000000000',
        actor: { type: 'system' as const, label: 'test' },
        action: 'test.filler',
        result: 'info' as const,
        details: { i },
      })),
      h.db,
    );
    // Someone else holds the lease: our writes are refused, so we stop after the first batch.
    await h.db.query(
      `UPDATE audit_sinks SET lease_owner = 'other-replica', lease_until = now() + interval '1 minute' WHERE id = $1`,
      [s.body.id],
    );
    const stale = await row();
    expect(await deliverSink(h.app.deps, stale as never, 10, 'my-token')).toBe(500);
    expect((await row()).cursor_seq).toBe(stale.cursor_seq);
    // The real owner delivers everything.
    const fresh = await deliverSink(h.app.deps, (await row()) as never, 50, 'other-replica');
    expect(fresh).toBeGreaterThan(1000);
    const after = Number((await row()).cursor_seq);
    // A stale copy (old cursor) delivering again must not rewind the cursor.
    await deliverSink(h.app.deps, stale as never, 1, null);
    expect(Number((await row()).cursor_seq)).toBe(after);
  });

  it('the destination list counts lag only up to a cap', async () => {
    const { lagCap } = await import('../../apps/api/src/routes/auditSinks.ts');
    const a = new Client(h.app);
    await a.login('admin');
    const s = await a.post('/api/audit/sinks', { name: 'Lag test', url, format: 'json' });
    await h.db.query(`UPDATE audit_sinks SET enabled = false WHERE id = $1`, [s.body.id]);
    const total = (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE tenant_id = 'tnt_demo0000000000000000000000000'`,
    ))!.n;
    const lag = async () =>
      (await a.get('/api/audit/sinks')).body.items.find((x: { id: string }) => x.id === s.body.id).lag as number;
    expect(total).toBeGreaterThan(20);
    expect(await lag()).toBeGreaterThanOrEqual(total);
    const usual = lagCap.events;
    lagCap.events = 20;
    try {
      expect(await lag()).toBe(21); // "more than 20"
    } finally {
      lagCap.events = usual;
    }
  });
});
