/** Every date computation in SQL is UTC (audit month partitions, hourly charts), whatever the server's own zone. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createHarness, type Harness } from '../helpers/harness.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});

describe('the database works in UTC', () => {
  it('sessions use UTC, and a month starts at UTC midnight', async () => {
    expect((await h.db.one<{ tz: string }>(`SELECT current_setting('TimeZone') AS tz`))!.tz).toMatch(
      /^(UTC|Etc\/UTC)$/,
    );
    const r = await h.db.one<{ start: Date }>(
      `SELECT date_trunc('month', '2026-12-31T23:30:00-05:00'::timestamptz) AS start`,
    );
    expect(new Date(r!.start).toISOString()).toBe('2027-01-01T00:00:00.000Z');
  });

  it.runIf(!!process.env.DNB_TEST_PG_URL)('even where the database itself is set to another time zone', async () => {
    const { default: pg } = await import('pg');
    const { createDb } = await import('../../apps/api/src/db/index.ts');
    const name = (await h.db.one<{ d: string }>(`SELECT current_database() AS d`))!.d;
    const asOwner = async (sql: string) => {
      const c = new pg.Client({ connectionString: process.env.DNB_TEST_PG_URL });
      await c.connect();
      try {
        await c.query(sql);
      } finally {
        await c.end();
      }
    };
    await asOwner(`ALTER DATABASE "${name}" SET TimeZone = 'America/New_York'`);
    const fresh = await createDb({ url: h.db.url! });
    try {
      expect((await fresh.one<{ tz: string }>(`SELECT current_setting('TimeZone') AS tz`))!.tz).toBe('UTC');
    } finally {
      await fresh.close();
      await asOwner(`ALTER DATABASE "${name}" RESET TimeZone`);
    }
  });
});
