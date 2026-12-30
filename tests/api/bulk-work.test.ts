/** Work on many rows at once: the same results as one by one, and nothing old over something newer. */
import type { Agent } from 'node:http';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { every, STUCK_MS } from '../../apps/api/src/lib/every.ts';
import { Recent } from '../../apps/api/src/lib/recent.ts';
import { asSystem } from '../../apps/api/src/db/scope.ts';
import { Cluster } from '../../apps/api/src/services/cluster.ts';
import { domainRecheckSweep } from '../../apps/api/src/routes/domains.ts';
import { accessReviewSweep } from '../../apps/api/src/services/accessReviews.ts';
import { guestSweep } from '../../apps/api/src/services/guests.ts';
import { connectorHealthSweep, retiredKeySweep } from '../../apps/api/src/services/jobs.ts';
import { securityReportSweep } from '../../apps/api/src/services/securityReport.ts';
import { StreamBudget } from '../../apps/api/src/services/streamBudget.ts';
import { massDownloadSweep } from '../../apps/api/src/services/unusual.ts';
import { recomputePosture, recomputePostures, silentDeviceSweep } from '../../apps/api/src/services/posture.ts';
import { WebStreamAgents } from '../../apps/api/src/services/webStream.ts';
import { createHarness, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
const q = <R = Record<string, any>>(sql: string, p: unknown[] = []) =>
  asSystem(() => h.db.query<R & object>(sql, p as never));
beforeAll(async () => {
  h = await createHarness();
});
afterAll(() => h.close());

describe('a job that repeats', () => {
  afterEach(() => vi.useRealTimers());
  it('never runs twice at once, however long a run takes; that is said; and it goes on after a failure', async () => {
    vi.useFakeTimers();
    const said: string[] = [];
    const stuck: boolean[] = [];
    let runs = 0;
    let atOnce = 0;
    let most = 0;
    let end: (() => void) | undefined;
    let how: 'wait' | 'throw' | 'reject' = 'wait';
    const timer = every(
      1000,
      async () => {
        runs++;
        most = Math.max(most, ++atOnce);
        try {
          if (how === 'reject') await Promise.reject(new Error('later'));
          await new Promise<void>((ok) => (end = ok));
        } finally {
          atOnce--;
        }
      },
      'the job failed',
      { log: (text) => said.push(text), stuck: (_job, yes) => stuck.push(yes) },
    );
    await vi.advanceTimersByTimeAsync(5000);
    expect(runs).toBe(1); // its other turns were left out
    await vi.advanceTimersByTimeAsync(3 * STUCK_MS);
    expect([runs, most]).toEqual([1, 1]);
    expect(said).toHaveLength(3); // once every 15 minutes, not every second
    expect(said[0]).toMatch(/has been running for 15 minutes, and won't start again before it ends/);
    expect(stuck).toEqual([true]);
    end!(); // it ends after all
    how = 'reject';
    await vi.advanceTimersByTimeAsync(1000);
    expect([runs, stuck]).toEqual([2, [true, false]]);
    await vi.advanceTimersByTimeAsync(1000);
    expect([runs, said.slice(3)]).toEqual([3, ['the job failed', 'the job failed']]);
    clearInterval(timer);
    await vi.advanceTimersByTimeAsync(10_000);
    expect([runs, most, stuck.length]).toEqual([3, 1, 2]);
  });
  it('a job that throws at once counts as failed, too', async () => {
    vi.useFakeTimers();
    const said: string[] = [];
    const job = () => {
      throw new Error('at once');
    };
    const timer = every(1000, job, 'the job failed', { log: (t) => said.push(t) });
    await vi.advanceTimersByTimeAsync(2000);
    clearInterval(timer);
    expect(said).toEqual(['the job failed', 'the job failed']);
  });
});

describe('a job that only one copy of DNB does', () => {
  const copies = () => [0, 1].map(() => new Cluster(h.db, Buffer.alloc(32), undefined));
  it('stays with it for as long as it takes, also longer than the lease', async () => {
    const [a, b] = copies() as [Cluster, Cluster];
    let end!: (v: string) => void;
    const first = asSystem(() => a.whileLeased('long', 1, () => new Promise<string>((ok) => (end = ok))));
    let others = 0;
    const other = () =>
      asSystem(() =>
        b.whileLeased('long', 1, () => {
          others++;
          return Promise.resolve();
        }),
      );
    await expect.poll(() => end).toBeDefined();
    for (let i = 0; i < 5; i++) {
      await new Promise((ok) => setTimeout(ok, 500)); // 2.5 seconds, with a lease of one
      await other();
    }
    expect(others).toBe(0);
    end('done');
    expect(await first).toBe('done');
    await expect.poll(() => other().then(() => others), { timeout: 5000 }).toBe(1); // it runs out by itself
  });
  it('while the database is away it stops by itself, before another copy can begin', async () => {
    const [a, b] = copies() as [Cluster, Cluster];
    const items: string[] = [];
    const work = (who: string) => async (held: () => boolean) => {
      for (let i = 0; i < 100; i++) {
        if (!held()) return 'stopped';
        items.push(who);
        await new Promise((ok) => setTimeout(ok, 50));
      }
      return 'all done';
    };
    const lease = a.lease.bind(a);
    let away = false;
    a.lease = (name, seconds) => (away ? Promise.reject(new Error('no route to the database')) : lease(name, seconds));
    const first = asSystem(() => a.whileLeased('away', 1, work('a')));
    await expect.poll(() => items.length).toBeGreaterThan(2);
    away = true;
    let got = false;
    const next = async () => {
      if (!got)
        await asSystem(() =>
          b.whileLeased(
            'away',
            1,
            () => ((got = true), work('b')(() => items.length < 200 && items.filter((x) => x === 'b').length < 5)),
          ),
        );
      return got;
    };
    await expect.poll(next, { timeout: 8000, interval: 50 }).toBe(true);
    expect(await first).toBe('stopped');
    expect(items.lastIndexOf('a')).toBeLessThan(items.indexOf('b')); // never both
    // Back again, and too late: it doesn't take the lease from whoever has it.
    away = false;
    expect(items.filter((x) => x === 'b')).toHaveLength(5);
  });
  it('the jobs that go through a list ask before each item', async () => {
    const d = h.app.deps;
    const no = () => false;
    const audit = vi.spyOn(d.audit, 'record');
    const many = vi.spyOn(d.audit, 'recordMany');
    try {
      await q(
        `UPDATE devices SET last_checkin_at = now() - interval '90 days', posture_status = 'healthy' WHERE id = 'dev_alice_mbp'`,
      );
      expect(await asSystem(() => silentDeviceSweep(d, no))).toBe(0);
      expect(await asSystem(() => guestSweep(d, no))).toBe(0);
      expect(await asSystem(() => accessReviewSweep(d, undefined, no))).toBe(0);
      expect(await asSystem(() => massDownloadSweep(d, no))).toBe(0);
      expect(await asSystem(() => securityReportSweep(d, undefined, no))).toBe(0);
      expect(await asSystem(() => domainRecheckSweep(d, undefined, no))).toBeLessThanOrEqual(0);
      await asSystem(() => retiredKeySweep(d, 0, no));
      expect(audit).not.toHaveBeenCalled();
      expect(many).not.toHaveBeenCalled();
      expect(await asSystem(() => silentDeviceSweep(d))).toBeGreaterThan(0); // the next turn does it
    } finally {
      audit.mockRestore();
      many.mockRestore();
    }
  });
  it('a failure is passed on, and the lease is not renewed any more', async () => {
    const [a, b] = copies() as [Cluster, Cluster];
    await expect(asSystem(() => a.whileLeased('bad', 1, () => Promise.reject(new Error('no'))))).rejects.toThrow('no');
    const next = () => asSystem(() => b.whileLeased('bad', 1, () => Promise.resolve('mine')));
    await expect.poll(next, { timeout: 5000 }).toBe('mine');
  });
});

describe('what is remembered for a while', () => {
  it('ends with its time; when it is full, only the oldest go', () => {
    const r = new Recent<number>(3, 1000);
    r.set('a', 1, 0);
    r.set('b', 2, 100);
    r.set('c', 3, 200);
    expect([r.get('a', 999), r.get('a', 1000), r.get('gone', 0)]).toEqual([1, undefined, undefined]);
    r.set('a', 4, 300); // written again: no longer the oldest
    r.set('d', 5, 400);
    expect([r.get('a', 400), r.get('b', 400), r.get('c', 400), r.get('d', 400)]).toEqual([4, undefined, 3, 5]);
    r.set('e', 6, 1250); // c is too old by now
    expect([r.size, r.get('c', 1250), r.get('a', 1250)]).toEqual([3, undefined, 4]);
    r.delete('a');
    expect(r.get('a', 1250)).toBeUndefined();
    const none = new Recent<number>(3, 0);
    none.set('a', 1, 5);
    expect(none.get('a', 5)).toBeUndefined();
  });
});

describe('connections to apps', () => {
  const make = (max: number) => new WebStreamAgents(() => Promise.reject(new Error('not used')), 1000, max);
  const work = (a: Agent, on: boolean) => {
    const s = a.sockets as Record<string, unknown[] | undefined>;
    if (on) s['h:80:'] = [{ destroy: () => undefined }];
    else delete s['h:80:'];
  };
  it('at the limit the one without work the longest goes, never one at work, and nobody shares', () => {
    const p = make(2);
    const of = (who: string, app = 'app', port = 80) => p.get('g', app, 'h', port, false, who);
    try {
      const ann = of('ann')!;
      const ben = of('ben')!;
      expect(of('ann')).toBe(ann); // used again: Ben's has been idle longer
      const cid = of('cid')!;
      expect(p.size).toBe(2);
      expect(of('ann')).toBe(ann);
      expect(cid).not.toBe(ben);
      work(ann, true);
      work(cid, true);
      expect(p.connections()).toEqual({ active: 2, idle: 0, waiting: 0 });
      expect(of('ben')).toBeUndefined();
      expect([of('ann'), of('cid')]).toEqual([ann, cid]); // whoever is there goes on
      work(cid, false);
      expect(of('ben')).toBeDefined();
      expect(of('ann')).toBe(ann);
    } finally {
      p.close();
    }
  });
  it("an app that moved gets new ones; other apps' stay", () => {
    const p = make(100);
    try {
      const old = p.get('g', 'app', 'h', 80, false, 'ann');
      const other = p.get('g', 'app2', 'h', 80, false, 'ann');
      p.get('g', 'app', 'h', 81, false, 'ben');
      expect(p.size).toBe(2); // Ann's old one is gone, although Ben came first
      expect(p.get('g', 'app', 'h', 81, false, 'ann')).not.toBe(old);
      expect(p.get('g', 'app2', 'h', 80, false, 'ann')).toBe(other);
    } finally {
      p.close();
    }
  });
});

describe('how many connections may be open', () => {
  it('for all, for an organization and for one person; given back once; and idle ones make room', async () => {
    const said: string[] = [];
    const b = new StreamBudget(8, (limit) => said.push(limit)); // 8 in all, 4 for an organization, 2 for a person
    const take = (t: string, who: string) => b.take(t, who);
    const ann = [await take('t1', 'u:ann'), await take('t1', 'u:ann')];
    await expect(take('t1', 'u:ann')).rejects.toThrow('You have 2 connections open');
    await take('t2', 'u:ann'); // the same name elsewhere is somebody else
    await take('t1', 'u:ben');
    await take('t1', 'u:cid');
    await expect(take('t1', 'u:dan')).rejects.toMatchObject({
      code: 'DNB_BUSY',
      message: expect.stringMatching(/as many connections open as it can/),
    });
    await take('t2', 'u:x');
    await take('t3', 'u:x');
    await take('t3', 'u:y');
    expect(b.open).toBe(8);
    await expect(take('t4', 'u:z')).rejects.toThrow(/as it can at the moment/);
    expect(said).toEqual(['person', 'organization', 'all']);
    ann[0]!();
    ann[0]!(); // twice does no harm
    expect(b.open).toBe(7);
    await take('t4', 'u:z');
    b.makeRoom = () => ann[1]!();
    await take('t4', 'u:z'); // somebody's idle one was closed for it
    expect(b.open).toBe(8);
  });
  it('pools without work are closed when others need the room, those at work never', () => {
    const p = new WebStreamAgents(() => Promise.reject(new Error('not used')));
    try {
      const a = p.get('g', 'app', 'h', 80, false, 'ann')!;
      p.get('g', 'app', 'h', 80, false, 'ben');
      (a.sockets as Record<string, unknown[]>)['h:80:'] = [{ destroy: () => undefined }];
      p.releaseIdle();
      expect(p.size).toBe(1);
      expect(p.get('g', 'app', 'h', 80, false, 'ann')).toBe(a);
    } finally {
      p.close();
    }
  });
});

describe('which copy of DNB has a connector', () => {
  it('many are renewed at once, and none is taken from a copy that lives', async () => {
    const make = (url: string | undefined) => new Cluster(h.db, Buffer.alloc(32), url);
    const [a, b] = [make('http://a'), make('http://b')];
    const age = (id: string) =>
      q(`UPDATE connector_presence SET updated_at = now() - interval '10 minutes' WHERE connector_id = $1`, [id]);
    const at = async (id: string) =>
      (
        await q(
          `SELECT replica_id, group_id, updated_at > now() - interval '5 seconds' AS fresh FROM connector_presence WHERE connector_id = $1`,
          [id],
        )
      )[0];
    await a.announce('con_mine', 'g1', 'stream');
    await b.announce('con_theirs', 'g1', 'stream');
    await b.announce('con_dead', 'g1', 'stream');
    await age('con_mine');
    await age('con_dead');
    const many = Array.from({ length: 2100 }, (_, i) => ({ connectorId: `con_m${i}`, groupId: 'g2' }));
    await a.refresh([
      { connectorId: 'con_mine', groupId: 'g1' },
      { connectorId: 'con_mine', groupId: 'g9' }, // twice: the later one counts
      { connectorId: 'con_theirs', groupId: 'g1' },
      { connectorId: 'con_dead', groupId: 'g1' },
      ...many,
    ]);
    expect(await at('con_mine')).toEqual({ replica_id: a.replicaId, group_id: 'g9', fresh: true });
    expect((await at('con_theirs'))!.replica_id).toBe(b.replicaId);
    expect(await at('con_dead')).toMatchObject({ replica_id: a.replicaId, fresh: true });
    expect((await q(`SELECT count(*)::int AS n FROM connector_presence WHERE group_id = 'g2'`))[0]!.n).toBe(2100);
    await make(undefined).refresh([{ connectorId: 'con_alone', groupId: 'g1' }]); // a single copy keeps no such list
    expect(await at('con_alone')).toBeUndefined();
    await a.refresh([]);
  });
});

describe('judging devices', () => {
  const judge = (ids: string[], t = T) =>
    asSystem(() => recomputePostures(h.db, h.app.deps.audit, h.app.deps.metrics, t, ids));
  /** Copies of a healthy laptop. */
  const copies = async (prefix: string, n: number) => {
    const skip = [
      'id',
      'token_hash',
      'cert_fingerprint',
      'browser_token_hashes',
      'serial_number',
      'prev_cert_fingerprint',
    ];
    const cols = (
      await q<{ c: string }>(
        `SELECT column_name AS c FROM information_schema.columns WHERE table_name = 'devices' AND table_schema = 'public' AND is_generated = 'NEVER'`,
      )
    )
      .map((x) => x.c)
      .filter((c) => !skip.includes(c))
      .map((c) => `"${c}"`)
      .join(',');
    await q(
      `INSERT INTO devices (id, ${cols}) SELECT $1 || i, ${cols} FROM (SELECT * FROM devices WHERE id = 'dev_alice_mbp') x, generate_series(1, $2::int) i`,
      [prefix, n],
    );
    await q(`UPDATE devices SET last_checkin_at = now() WHERE id LIKE $1 || '%'`, [prefix]);
    return Array.from({ length: n }, (_, i) => `${prefix}${i + 1}`);
  };
  const status = async (id: string) =>
    (await q(`SELECT posture_status AS s, failed_checks AS f FROM devices WHERE id = $1`, [id]))[0]!;
  const history = async (prefix: string) =>
    (await q(`SELECT count(*)::int AS n FROM device_posture_checks WHERE device_id LIKE $1 || '%'`, [prefix]))[0]!.n;
  const changes = async (prefix: string) =>
    (
      await q(
        `SELECT count(*)::int AS n FROM audit_events WHERE action = 'device.posture_changed' AND target_id LIKE $1 || '%'`,
        [prefix],
      )
    )[0]!.n;

  it('many at once: each its own result, one line of history each, and the log hears of changes only', async () => {
    const ids = await copies('dev_many_', 250);
    await judge(ids); // whatever the copy began with
    const [h0, c0] = [await history('dev_many_'), await changes('dev_many_')];
    await q(`UPDATE devices SET disk_encrypted = false WHERE id = 'dev_many_7'`);
    await q(`UPDATE devices SET lost_at = now() WHERE id = 'dev_many_201'`);
    await q(`UPDATE devices SET deleted_at = now() WHERE id = 'dev_many_9'`);
    const before = (await status('dev_many_8')).s;
    const r = await judge([...ids, ...ids, 'dev_not_there']);
    expect(r.size).toBe(249);
    expect(r.has('dev_many_9')).toBe(false);
    expect(await status('dev_many_201')).toEqual({ s: 'blocked', f: ['lost'] });
    expect((await status('dev_many_7')).f).toContain('disk_encryption');
    expect((await status('dev_many_8')).s).toBe(before);
    expect(await history('dev_many_')).toBe(h0 + 249);
    expect(await changes('dev_many_')).toBe(c0 + 2);
    expect((await judge(ids, 'tnt_other')).size).toBe(0); // another organization's are not touched
    expect((await judge([])).size).toBe(0);
  });

  it('one that is gone has no result', async () => {
    const { audit, metrics } = h.app.deps;
    expect(await asSystem(() => recomputePosture(h.db, audit, metrics, T, 'dev_gone'))).toBeUndefined();
  });

  it('result, history and log are written together, or none of them', async () => {
    const ids = await copies('dev_whole_', 3);
    await judge(ids);
    const before = [await status('dev_whole_2'), await history('dev_whole_'), await changes('dev_whole_')];
    await q(`UPDATE devices SET lost_at = now() WHERE id = 'dev_whole_2'`);
    const { audit, metrics } = h.app.deps;
    const inc = vi.spyOn(metrics.postureFailures, 'inc');
    const spy = vi.spyOn(audit, 'recordMany').mockRejectedValueOnce(new Error('the log is not there'));
    try {
      await expect(judge(ids)).rejects.toThrow('the log is not there');
      expect(inc).not.toHaveBeenCalled(); // counted when it is true
      expect([await status('dev_whole_2'), await history('dev_whole_'), await changes('dev_whole_')]).toEqual(before);
      // So the next time still sees the change, and logs it.
      expect((await judge(ids)).get('dev_whole_2')!.status).toBe('blocked');
      expect(await changes('dev_whole_')).toBe(before[2] + 1);
    } finally {
      spy.mockRestore();
      inc.mockRestore();
    }
  });

  // Two connections that wait for each other: only a PostgreSQL server has them.
  describe.runIf(!!process.env.DNB_TEST_PG_URL)('while a computer reports at the same moment', () => {
    const during = async (id: string, change: string) => {
      const { default: pg } = await import('pg');
      const other = new pg.Client({ connectionString: h.db.url });
      const watcher = new pg.Client({ connectionString: h.db.url });
      await Promise.all([other.connect(), watcher.connect()]);
      try {
        await other.query('BEGIN');
        await other.query(`UPDATE devices SET ${change} WHERE id = $1`, [id]);
        const judged = judge([id]);
        await expect
          .poll(
            async () =>
              (
                await watcher.query(
                  `SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'SELECT * FROM devices%FOR UPDATE'`,
                )
              ).rowCount,
            { timeout: 10_000 },
          )
          .toBe(1);
        await other.query('COMMIT');
        return (await judged).get(id)!;
      } finally {
        await Promise.all([other.end(), watcher.end()]);
      }
    };
    it.each([
      ['no longer encrypted', 'disk_encrypted = false', 'disk_encryption'],
      ['reported lost', 'lost_at = now()', 'lost'],
    ])('it is judged by what is true afterwards: %s', async (name, change, failed) => {
      const [id] = (await copies(`dev_${failed}_`, 1)) as [string];
      expect((await judge([id])).get(id)!.failed).not.toContain(failed);
      const r = await during(id, change);
      expect(r.failed, name).toContain(failed);
      expect((await status(id)).f).toContain(failed);
      expect((await status(id)).s).toBe(r.status);
    });
    it('the profile is changed while a check waits: the result comes from the new one', async () => {
      const [id] = (await copies('dev_profile_', 1)) as [string];
      await q(`UPDATE devices SET edr_running = false WHERE id = $1`, [id]);
      const profile = (on: boolean) =>
        q(
          `UPDATE tenants SET settings = jsonb_set(settings, '{posture}', COALESCE(settings->'posture', '{}') || $2::jsonb) WHERE id = $1`,
          [T, JSON.stringify({ requireEdr: on })],
        );
      await profile(false);
      expect((await judge([id])).get(id)!.failed).not.toContain('edr'); // known now, also to the cache
      const { default: pg } = await import('pg');
      const other = new pg.Client({ connectionString: h.db.url });
      await other.connect();
      try {
        await other.query('BEGIN');
        await other.query(`SELECT 1 FROM devices WHERE id = $1 FOR UPDATE`, [id]); // another copy of DNB is at this device
        const late = judge([id]);
        await new Promise((ok) => setTimeout(ok, 300));
        await profile(true); // saved while the check waits for the device
        await other.query('COMMIT');
        expect((await late).get(id)!.failed).toContain('edr');
        expect((await status(id)).f).toContain('edr');
      } finally {
        await other.end();
        await profile(false);
      }
    });
    it('a computer that reports without a pause never gets an old result', async () => {
      const [id] = (await copies('dev_busy_', 1)) as [string];
      const { default: pg } = await import('pg');
      const other = new pg.Client({ connectionString: h.db.url });
      await other.connect();
      try {
        let on = true;
        let writes = 0;
        const reports = (async () => {
          while (on)
            await other.query(`UPDATE devices SET disk_encrypted = $2 WHERE id = $1`, [id, ++writes % 2 === 0]);
        })();
        for (let i = 0; i < 40; i++) {
          const failed = (await judge([id])).get(id)!.failed;
          expect(Array.isArray(failed)).toBe(true);
        }
        on = false;
        await reports;
        await other.query(`UPDATE devices SET disk_encrypted = false WHERE id = $1`, [id]);
        expect((await judge([id])).get(id)!.failed).toContain('disk_encryption');
        // Every line of the history belongs to one of the two things it said, and none is missing.
        expect(await history('dev_busy_')).toBe(41);
      } finally {
        await other.end();
      }
    });
    it('two at once over the same devices, in any order, both finish', async () => {
      const ids = await copies('dev_two_', 60);
      const r = await Promise.all([judge(ids), judge([...ids].reverse()), judge(ids.slice(20))]);
      expect(r.map((x) => x.size)).toEqual([60, 60, 40]);
    });
  });
});

describe('connectors that go silent together', () => {
  it('all are marked and logged; one that fails is left for next time and costs nobody else', async () => {
    const d = h.app.deps;
    await q(
      `INSERT INTO connectors (id, tenant_id, connector_group_id, name, status, last_heartbeat_at)
       SELECT 'con_s' || i, g.tenant_id, g.id, 'silent ' || i, 'healthy', now() - interval '1 hour' FROM (SELECT * FROM connector_groups WHERE tenant_id = $1 LIMIT 1) g, generate_series(1, 120) i`,
      [T],
    );
    const real = d.audit.record.bind(d.audit);
    const spy = vi.spyOn(d.audit, 'record').mockImplementation((e, t) => {
      if (e.target?.label === 'silent 60') return Promise.reject(new Error('the log is not there'));
      return real(e, t);
    });
    const left = async () =>
      (await q(`SELECT name FROM connectors WHERE id LIKE 'con_s%' AND status <> 'offline'`)).map((x) => x.name);
    const logged = async () =>
      (
        await q(
          `SELECT count(*)::int AS n, count(DISTINCT target_id)::int AS each FROM audit_events WHERE action = 'connector.heartbeat_failed' AND target_id LIKE 'con_s%'`,
        )
      )[0];
    try {
      await expect(asSystem(() => connectorHealthSweep(d))).rejects.toThrow('the log is not there');
      expect(await left()).toEqual(['silent 60']);
      expect(await logged()).toEqual({ n: 119, each: 119 });
    } finally {
      spy.mockRestore();
    }
    await asSystem(() => connectorHealthSweep(d));
    expect(await left()).toEqual([]);
    expect(await logged()).toEqual({ n: 120, each: 120 });
  });
});
