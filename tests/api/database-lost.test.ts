/** The database hangs up at the worst moment: while a transaction waits between two statements. Found by the long run (tools/soak). */
import pg from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createDb, type Db } from '../../apps/api/src/db/index.ts';
import { testDb } from '../helpers/harness.ts';

const admin = process.env.DNB_TEST_PG_URL;
describe.skipIf(!admin)('a connection that the server ends', () => {
  let db: Db;
  let drop: () => Promise<void>;
  let own: Db;
  beforeAll(async () => {
    ({ db, drop } = await testDb());
    own = await createDb({ url: db.url! });
  });
  afterAll(async () => {
    await own.close();
    await drop();
  });
  const end = async (pid: number) => {
    const c = new pg.Client({ connectionString: admin });
    await c.connect();
    await c.query('SELECT pg_terminate_backend($1)', [pid]);
    await c.end();
  };

  it('fails that transaction only: the program goes on, and the next question gets a new connection', async () => {
    const strays: unknown[] = [];
    const stray = (e: unknown) => strays.push(e);
    process.on('uncaughtException', stray);
    try {
      const work = own.tx(async (t) => {
        const { pid } = (await t.one<{ pid: number }>('SELECT pg_backend_pid() AS pid'))!;
        await end(pid);
        await new Promise((r) => setTimeout(r, 200)); // nobody asks anything just now
        await t.query('SELECT 1');
      });
      await expect(work).rejects.toThrow(/terminat|connection/i);
      expect(await own.one('SELECT 1 AS n')).toEqual({ n: 1 });
      expect(strays).toEqual([]);
    } finally {
      process.off('uncaughtException', stray);
    }
  });
});
