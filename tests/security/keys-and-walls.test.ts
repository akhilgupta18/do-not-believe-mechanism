/** The keys when something goes wrong, and the wall between organizations when a lot happens at once. */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Db } from '../../apps/api/src/db/index.ts';
import { asSystem, dbScope } from '../../apps/api/src/db/scope.ts';
import {
  Keyring,
  KeyDestroyedError,
  LocalKeyProvider,
  SECRET_COLUMNS,
  unreachable,
  type KeyProvider,
} from '../../apps/api/src/services/keys.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';
import { createHarness, type Harness } from '../helpers/harness.ts';

const DEMO = 'tnt_demo0000000000000000000000000';
let h: Harness;
let db: Db;
let other: string;
beforeAll(async () => {
  h = await createHarness();
  db = h.db;
  other = (await createTenant(db, { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test', actor: 'test' }))
    .tenantId;
});
afterAll(async () => {
  await h.close();
});

describe('nothing encrypted is forgotten', () => {
  it('every encrypted column of the database is known to the rotation of keys', async () => {
    // A column that is missing there would lose its content: the old key is destroyed after a rotation.
    const there = await asSystem(() =>
      db.query<{ c: string }>(
        `SELECT table_name || '.' || column_name AS c FROM information_schema.columns WHERE table_schema = 'public' AND column_name LIKE '%\\_enc'`,
      ),
    );
    const sort = (l: string[]) => l.sort((a, b) => a.localeCompare(b));
    expect(sort(there.map((x) => x.c))).toEqual(sort(SECRET_COLUMNS.map((c) => `${c.table}.${c.column}`)));
  });
  it('a secret opens only for its organization and its purpose', async () => {
    const k = h.app.deps.keys;
    const sealed = await k.encrypt(DEMO, 'app.sign_in', 'the key to the server');
    expect(await k.decrypt(DEMO, 'app.sign_in', sealed)).toBe('the key to the server');
    await expect(k.decrypt(other, 'app.sign_in', sealed)).rejects.toThrow(/does not belong/);
    for (const { purpose } of SECRET_COLUMNS)
      if (purpose !== 'app.sign_in') await expect(k.decrypt(DEMO, purpose, sealed), purpose).rejects.toThrow();
    const parts = sealed.split('.');
    parts[4] = Buffer.from('another text of mine').toString('base64url');
    await expect(k.decrypt(DEMO, 'app.sign_in', parts.join('.'))).rejects.toThrow();
  });
  it('secrets written while the key changes again and again can all be read afterwards', async () => {
    const k = h.app.deps.keys;
    const made: string[] = [];
    await Promise.all([
      (async () => {
        for (let i = 0; i < 4; i++) await k.rotateTenant(DEMO);
      })(),
      ...Array.from({ length: 40 }, async (_x, i) => {
        made[i] = await k.encrypt(DEMO, 'app.sign_in', `secret ${i}`);
      }),
    ]);
    await k.sweepRetired(); // in the time in which other copies may still use the old one, nothing is destroyed
    for (const [i, sealed] of made.entries()) expect(await k.decrypt(DEMO, 'app.sign_in', sealed)).toBe(`secret ${i}`);
  });
});

describe('the key service (Vault, AWS KMS) stops answering', () => {
  const down = () => Object.assign(new TypeError('fetch failed'));
  const setUp = async () => {
    const local = new LocalKeyProvider(Buffer.alloc(32, 7));
    const say = { error: undefined as Error | undefined, asked: 0 };
    const service: KeyProvider = {
      name: 'service',
      currentKekId: () => local.currentKekId(),
      wrap: (k, c) => local.wrap(k, c),
      unwrap: async (w, id, c) => {
        say.asked++;
        if (say.error) throw say.error;
        return local.unwrap(w, id, c);
      },
    };
    const t = (
      await createTenant(db, {
        name: 'Down',
        slug: `down-${Math.random().toString(36).slice(2, 8)}`,
        adminEmail: 'a@down.test',
        actor: 'test',
      })
    ).tenantId;
    const first = new Keyring(db, service);
    const sealed = await first.encrypt(t, 'app.sign_in', 'open me');
    const ring = new Keyring(db, service);
    const open = () => ring.decrypt(t, 'app.sign_in', sealed);
    return { say, open, t, ring };
  };
  const clock = () => vi.useFakeTimers({ toFake: ['Date'] });
  const later = (minutes: number) => vi.setSystemTime(Date.now() + minutes * 60_000);

  it('a key that was open stays usable for four hours, is asked for again now and then, and then no longer', async () => {
    const { say, open } = await setUp();
    const said = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    clock();
    try {
      expect(await open()).toBe('open me');
      say.error = down();
      later(11);
      expect(await open()).toBe('open me');
      const asked = say.asked;
      for (let i = 0; i < 20; i++) await open();
      expect(say.asked).toBe(asked); // not with every request
      later(1);
      expect(await open()).toBe('open me');
      expect(say.asked).toBe(asked + 1);
      expect(said.mock.calls.flat().join()).toMatch(/key service does not answer/);
      later(180);
      expect(await open()).toBe('open me');
      later(60);
      await expect(open()).rejects.toThrow('fetch failed');
      say.error = undefined;
      expect(await open()).toBe('open me'); // it is back: so are we
    } finally {
      vi.useRealTimers();
      said.mockRestore();
    }
  });
  it.each([
    ['no right', new Error('Vault transit decrypt/dnb: HTTP 403 permission denied')],
    ['the key was switched off', new Error('AWS KMS Decrypt: HTTP 400 DisabledException')],
  ])('"%s" is an answer: over at once, not in four hours', async (_what, no) => {
    const { say, open } = await setUp();
    clock();
    try {
      await open();
      say.error = no;
      later(11);
      await expect(open()).rejects.toThrow(no.message);
      say.error = down();
      await expect(open()).rejects.toThrow('fetch failed'); // and nothing was kept
    } finally {
      vi.useRealTimers();
    }
  });
  it('without having been open before, nothing opens; and a destroyed key stays destroyed', async () => {
    const { say, open, t, ring } = await setUp();
    say.error = down();
    await expect(open()).rejects.toThrow('fetch failed');
    say.error = undefined;
    await open();
    say.error = down();
    await asSystem(() =>
      db.query(`UPDATE data_keys SET status = 'destroyed', wrapped_key = NULL WHERE scope = $1`, [t]),
    );
    clock();
    try {
      later(11);
      await expect(open()).rejects.toThrow(KeyDestroyedError);
      await expect(ring.encrypt(t, 'app.sign_in', 'x')).rejects.toThrow(KeyDestroyedError);
    } finally {
      vi.useRealTimers();
    }
  });
  it.each([
    [Object.assign(new Error('x'), { name: 'TimeoutError' }), true],
    [new Error('Vault transit decrypt/dnb: HTTP 503 Vault is sealed'), true],
    [new Error('AWS KMS Decrypt: HTTP 400 ThrottlingException'), true],
    [new Error('AWS KMS Decrypt: HTTP 400 AccessDeniedException'), false],
    [new Error('Unsupported state or unable to authenticate data'), false],
    [new Error('KEK local:5031 is not configured'), false],
  ])('%s: down = %s', (e, is) => {
    expect(unreachable(e)).toBe(is);
  });
});

describe('the wall between organizations', () => {
  it('holds on shared connections, however requests mix, fail and break off', async () => {
    const inside = <T>(tenantId: string, fn: () => Promise<T>) => dbScope.run({ tenantId, system: false }, fn);
    const wrong: string[] = [];
    let n = 7;
    const dice = (max: number) => (n = (n * 48271) % 2147483647) % max;
    const tenants = [DEMO, other];
    const look = async (d: Pick<Db, 'query'>, mine: string) => {
      for (const table of ['users', 'applications', 'policies', 'audit_events'])
        for (const r of await d.query<{ t: string }>(`SELECT DISTINCT tenant_id AS t FROM ${table}`))
          if (r.t !== mine) wrong.push(`${table}: ${mine} saw ${r.t}`);
    };
    const jobs = Array.from({ length: 400 }, () => ({ mine: tenants[dice(2)]!, kind: dice(6) }));
    const work = async () => {
      for (let j = jobs.pop(); j; j = jobs.pop()) {
        const { mine, kind } = j;
        if (kind === 0) await asSystem(() => db.query(`SELECT count(*) FROM users`));
        else if (kind === 1) await inside(mine, () => db.query(`SELECT * FROM no_such_table`)).catch(() => undefined);
        else if (kind === 2)
          await inside(mine, () =>
            db.tx(async (t) => {
              await look(t, mine);
              await t.query(`UPDATE users SET display_name = display_name`);
              throw new Error('broken off');
            }),
          ).catch((e: Error) => {
            if (e.message !== 'broken off') wrong.push(e.message);
          });
        else if (kind === 3) await inside(mine, () => db.tx((t) => look(t, mine)));
        else await inside(mine, () => look(db, mine));
      }
    };
    await Promise.all(Array.from({ length: 25 }, work));
    expect([...new Set(wrong)]).toEqual([]);
    // And each of them did see something: an empty answer would prove nothing.
    for (const t of tenants)
      expect((await inside(t, () => db.query(`SELECT 1 FROM users`))).length, t).toBeGreaterThan(0);
  });
  it('the login of requests owns nothing, may make nothing, and every function it borrows rights from has a fixed path', async () => {
    const me = (await db.one<Record<string, boolean>>(
      `SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication, has_schema_privilege(current_user, 'public', 'CREATE') AS makes_tables
         FROM pg_roles WHERE rolname = current_user`,
    ))!;
    expect(Object.entries(me).filter(([, v]) => v)).toEqual([]);
    expect(
      await db.query(`SELECT relname FROM pg_class c JOIN pg_namespace s ON s.oid = c.relnamespace
                       WHERE s.nspname IN ('public', 'dnb_internal') AND pg_get_userbyid(c.relowner) = current_user`),
    ).toEqual([]);
    const borrowed = await db.ownerTx((t) =>
      t.query<{ name: string; path: string | null }>(
        `SELECT p.proname AS name, (SELECT c FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%') AS path
           FROM pg_proc p JOIN pg_namespace s ON s.oid = p.pronamespace WHERE p.prosecdef AND s.nspname IN ('public', 'dnb_internal')`,
      ),
    );
    expect(borrowed.length).toBeGreaterThan(3);
    for (const f of borrowed) expect(f.path, f.name).toMatch(/^search_path=pg_catalog/);
  });
});
