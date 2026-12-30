import { expect, it } from 'vitest';
import { createHarness } from '../helpers/harness.ts';

/**
 * The same sweep with the database's own protection (row-level security) switched off: every route must keep organizations
 * apart by itself, too (threat model A38). With it on, a route that lost its filter would go unnoticed.
 */
process.env.DNB_TEST_NO_RLS = '1';

it('the database really shows everything here, or the sweep below would prove nothing', async () => {
  const h = await createHarness();
  try {
    expect(h.db.rls).toBe(false);
  } finally {
    await h.close();
  }
});
await import('./tenant-sweep.test.ts');
