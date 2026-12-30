/** Session fixation between apps on an https installation (threat model A115), through the whole launch. Its own file: https changes the names of our cookies. */
import { expect, it } from 'vitest';
import { createHarness, DEMO_PASSWORD, FakeConnector, type Harness } from '../helpers/harness.ts';

const CONSOLE = 'access.example.com';
const APP = 'grafana.apps.example.com';
/** A browser: cookies by host, and what another app planted for the whole apps domain. */
async function browser(h: Harness, name: string, planted: Record<string, string>) {
  const jars = new Map<string, Map<string, string>>([
    [CONSOLE, new Map()],
    [APP, new Map(Object.entries(planted))],
  ]);
  const go = async (method: 'GET' | 'POST', url: string, host = CONSOLE, payload?: object) => {
    const jar = jars.get(host)!;
    const r = await h.app.inject({
      method,
      url,
      payload,
      headers: {
        host,
        cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; '),
        'x-csrf-token': jars.get(CONSOLE)!.get('__Host-dnb_csrf') ?? '',
      },
    });
    for (const c of ([] as string[]).concat(r.headers['set-cookie'] ?? [])) {
      const [pair] = c.split(';');
      const i = pair!.indexOf('=');
      if (pair!.slice(i + 1)) jar.set(pair!.slice(0, i), pair!.slice(i + 1));
      else jar.delete(pair!.slice(0, i));
    }
    return r;
  };
  const email = `${name}@demo.dnb.local`;
  await go('GET', '/api/auth/session');
  await go('POST', '/api/auth/login', CONSOLE, { email, password: DEMO_PASSWORD });
  expect(
    (
      await go('POST', '/api/auth/mfa', CONSOLE, {
        code: (await go('GET', `/api/dev/mfa-code?email=${email}`)).json().code,
      })
    ).statusCode,
  ).toBe(200);
  await go('POST', '/api/portal/devices', CONSOLE, {
    name: 'pc',
    osType: 'macos',
    osVersion: '26.1',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
    managed: true,
  });
  const acc = await go('POST', '/api/portal/apps/app_grafana/access', CONSOLE, {});
  expect(acc.statusCode, acc.body).toBe(201);
  let u = new URL(acc.json().launch.url);
  for (const host of [APP, CONSOLE, APP]) {
    const r = await go('GET', u.pathname + u.search, host);
    expect(r.statusCode, r.body).toBe(302);
    u = new URL(String(r.headers.location), `https://${APP}`);
  }
  return { go, app: jars.get(APP)! };
}

it("a session that another app planted before the person's first visit does not reach the app", async () => {
  const h = await createHarness({
    publicUrl: `https://${CONSOLE}`,
    webOrigin: `https://${CONSOLE}`,
    appsDomain: 'apps.example.com',
  });
  // Like most frameworks: it keeps the session it is given, and makes one only when there is none.
  const con = new FakeConnector(h.app, (job) => {
    const sid = /(?:^|; )sid=([^;]*)/.exec(job.headers.cookie ?? '')?.[1];
    return {
      ok: true,
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: `session ${sid ?? 'new'}`,
      setCookies: sid ? [] : ['sid=fresh; HttpOnly; Path=/'],
    };
  });
  try {
    await con.register(h.enrollmentToken);
    await con.heartbeat();
    con.start();
    const alice = await browser(h, 'alice', {});
    expect((await alice.go('GET', '/', APP)).body).toBe('session new');
    expect(alice.app.get('__Host-h.sid')).toBe('fresh');
    expect((await alice.go('GET', '/', APP)).body).toBe('session fresh');
    await expect
      .poll(
        async () =>
          (await h.db.one<{ n: string[] }>(`SELECT held_cookies AS n FROM applications WHERE id = 'app_grafana'`))!.n,
      )
      .toEqual(['sid']);
    const again = await browser(h, 'alice', { sid: 'MALLORYS', theme: 'dark' });
    expect((await again.go('GET', '/', APP)).body).toBe('session new');
    expect(con.served.at(-1)!.headers!.cookie).toBe('theme=dark');
    expect((await again.go('GET', '/', APP)).body).toBe('session fresh');
  } finally {
    con.stop();
    await h.close();
  }
}, 30_000);
