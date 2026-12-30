/** Basics of accounts that a check against OWASP ASVS found missing: passwords others try first, caches, and one's own sign-ins. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { hashPassword, verifyPassword } from '../../apps/api/src/lib/crypto.ts';
import { assertPasswordRules, isCommon } from '../../apps/api/src/lib/passwordRules.ts';
import { Client, createHarness, DEMO_PASSWORD, type Harness } from '../helpers/harness.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h.close();
});

describe('a new password', () => {
  const refuses = (password: string) => () =>
    assertPasswordRules({ email: 'maria@acme.test', organization: 'Acme Corp.' }, password);
  it.each([
    ['1q2w3e4r5t6y', /Many people use/],
    ['1Q2W3E4R5T6Y', /Many people use/],
    ['aaaaaaaaaaaaaaaa', /more different characters/],
    ['121212121212', /more different characters/],
    ['maria-loves-tea', /your email name/],
    ['AcmeCorp2026!', /everybody here knows/],
    ['acme-corp-#123', /everybody here knows/],
    ['Do Not Believe 1', /everybody here knows/],
  ])('%s is refused, and says why', (p, why) => {
    expect(refuses(p)).toThrow(why);
  });
  it.each(['correct horse battery staple', 'ünïcödé ist auch gut', 'the acmecorp picnic was rainy', 'x7#Kp2!vQ9zL'])(
    '%s is fine: no rules about capitals or signs',
    (p) => {
      expect(refuses(p)).not.toThrow();
    },
  );
  it('through the server: refused with the field, and the old one stays', async () => {
    const c = new Client(h.app);
    await c.login('bob');
    const r = await c.post('/api/auth/password', { currentPassword: DEMO_PASSWORD, newPassword: '1q2w3e4r5t6y' });
    expect(r.status).toBe(400);
    expect(r.body.error.details.fields).toEqual([{ path: 'newPassword', message: 'Too common' }]);
    await new Client(h.app).login('bob');
  });
  it('the list holds what it should, and only that', () => {
    expect(isCommon('1qaz2wsx3edc')).toBe(true);
    for (let i = 0; i < 2000; i++) expect(isCommon(`not on any list ${i * 7919}`)).toBe(false);
  });
  it('is stored with the cost OWASP recommends; an older, cheaper hash still opens', async () => {
    const now = await hashPassword('x7#Kp2!vQ9zL');
    expect(now).toMatch(/^scrypt\$32768\$8\$3\$/);
    expect(await verifyPassword('x7#Kp2!vQ9zL', now)).toBe(true);
    expect(await verifyPassword('x7#Kp2!vQ9zl', now)).toBe(false);
    expect(await verifyPassword('old', await hashPassword('old', 1))).toBe(true);
  });
  it('what stands in the database never decides how much work a check is; anything but our own forms is a wrong password', async () => {
    const good = await hashPassword('x7#Kp2!vQ9zL', 1);
    const [, , , , salt, hash] = good.split('$') as [string, string, string, string, string, string];
    const of = (N: unknown, r: unknown, p: unknown, s = salt, h = hash) => `scrypt$${N}$${r}$${p}$${s}$${h}`;
    expect(await verifyPassword('x7#Kp2!vQ9zL', of(32768, 8, 1))).toBe(true);
    const ms = async (stored: string) => {
      const t = performance.now();
      expect(await verifyPassword('x7#Kp2!vQ9zL', stored), stored.slice(0, 60)).toBe(false);
      return performance.now() - t;
    };
    const usual = await ms(await hashPassword('another'));
    for (const bad of [
      of(32768, 8, 1_000_000),
      of(32768, 8, 2),
      of(32768, 8, 0),
      of(32768, 8, -1),
      of(32768, 8, '1.0'),
      of(32768, 8, '1e3'),
      of(32768, 8, ' 1'),
      of(32768, 8, ''),
      of(2 ** 30, 8, 1),
      of(16384, 8, 1),
      of(32767, 8, 1),
      of('0x8000', 8, 1),
      of(32768, 1, 1),
      of(32768, 2 ** 29, 1),
      of(32768, 'NaN', 1),
      of(32768, 8, 1, 'c2FsdA=='),
      of(32768, 8, 1, `${'A'.repeat(200)}==`),
      of(32768, 8, 1, salt.replace(/.{4}$/, '!!==')),
      of(32768, 8, 1, ''),
      of(32768, 8, 1, salt, hash.slice(0, -4)),
      of(32768, 8, 1, salt, `AAAA${hash}`),
      of(32768, 8, 1, salt, ''),
      `${good}$x`,
      `${good}\n`,
      ` ${good}`,
      good.replace('scrypt', 'bcrypt'),
      'x'.repeat(5_000_000),
      '$$$$$',
      'scrypt',
    ])
      // As slow as any wrong password, so that nobody can tell such an account apart; and never much slower.
      expect(await ms(bad), bad.slice(0, 60)).toBeLessThan(usual * 6 + 500);
  }, 60_000);
});

describe('caches', () => {
  it('nothing the API says is kept, whether it is an answer or a refusal; pages of apps decide for themselves', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    for (const url of ['/api/portal/me', '/api/users', '/api/nothing', '/scim/v2/Users'])
      expect((await c.get(url)).headers['cache-control'], url).toBe('no-store');
    expect((await c.appReq('wiki', 'GET', '/api/x')).headers['cache-control']).not.toBe('no-store');
  });
});

describe('where I am signed in', () => {
  const at = async (who: string) => {
    const c = new Client(h.app);
    await c.login(who);
    return c;
  };
  const list = async (c: Client) =>
    (await c.get('/api/portal/sign-ins')).body.items as { id: string; current: boolean }[];

  it('shows each place once, this one first; ending one ends it there, with the apps opened there', async () => {
    const [here, there] = [await at('carol'), await at('carol')];
    const l = await list(here);
    expect(l.map((s) => s.current)).toEqual([true, false]);
    await h.db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, user_session_id, outcome, expires_at)
       SELECT 'as_there', tenant_id, id, 'app_wiki', $1, 'ALLOW', now() + interval '1 hour' FROM users WHERE id = 'usr_carol'`,
      [l[1]!.id],
    );
    expect((await here.post('/api/portal/sign-ins/end', { id: l[1]!.id })).body).toEqual({ ended: 1 });
    expect((await there.get('/api/portal/me')).status).toBe(401);
    expect((await here.get('/api/portal/me')).status).toBe(200);
    expect(await h.db.one(`SELECT terminated_by FROM access_sessions WHERE id = 'as_there'`)).toEqual({
      terminated_by: 'usr_carol',
    });
    expect(
      await h.db.one(`SELECT details FROM audit_events WHERE action = 'user.sign_ins_ended' ORDER BY seq DESC LIMIT 1`),
    ).toMatchObject({ details: { ended: 1 } });
  });
  it('everywhere else at once; this one stays', async () => {
    const [here, a, b] = [await at('dave'), await at('dave'), await at('dave')];
    expect((await here.post('/api/portal/sign-ins/end')).body.ended).toBe(2);
    for (const c of [a, b]) expect((await c.get('/api/portal/me')).status).toBe(401);
    expect(await list(here)).toHaveLength(1);
    expect((await here.post('/api/portal/sign-ins/end')).body.ended).toBe(0);
  });
  it("nobody sees or ends another person's, nor this very one by its number", async () => {
    const [mine, theirs] = [await at('alice'), await at('erin')];
    const [other] = await list(theirs);
    expect((await list(mine)).map((s) => s.id)).not.toContain(other!.id);
    expect((await mine.post('/api/portal/sign-ins/end', { id: other!.id })).status).toBe(404);
    expect((await theirs.get('/api/portal/me')).status).toBe(200);
    expect((await theirs.post('/api/portal/sign-ins/end', { id: other!.id })).status).toBe(404);
    expect((await new Client(h.app).get('/api/portal/sign-ins')).status).toBe(401);
  });
});
