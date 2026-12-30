// The person outside, for scripts/stack-drill.sh. It runs in a container on the "internet" network, which reaches
// only the gateway (as access.stack.test and *.apps.stack.test). It trusts the drill's own certificate authority
// (NODE_EXTRA_CA_CERTS). Plain Node.js, no dependencies: the image that runs it is the connector's.
//   node client.mjs outside | setup | access | code   (state is kept in /work between the steps)
// Also used by scripts/k8s-drill.sh, where Envoy Gateway stands in the gateway's place.
import { createHash, createHmac } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { connect as tcp } from 'node:net';
import { connect } from 'node:tls';

const CONSOLE = 'https://access.stack.test';
const APPS = 'apps.stack.test';
const STATE = '/work/state.json';
const step = process.argv[2];
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : `  ${JSON.stringify(String(detail).slice(0, 800))}`}`);
  if (!ok) failures++;
  return ok;
};
const must = (name, ok, detail) => {
  if (!check(name, ok, detail)) {
    console.log('stopping here: the next steps need this');
    process.exit(1);
  }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- A browser, more or less: cookies per host, the CSRF header, no automatic redirects ----
const state = step === 'outside' || step === 'setup' ? { jars: {} } : JSON.parse(readFileSync(STATE, 'utf8'));
const save = () => writeFileSync(STATE, JSON.stringify(state));
async function req(method, url, body, extra = {}) {
  const u = new URL(url, CONSOLE);
  const jar = (state.jars[u.host] ??= {});
  const headers = { ...extra };
  const cookie = Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
  if (cookie) headers.cookie = cookie;
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET') {
    headers.origin = u.origin;
    const csrf = jar['__Host-dnb_csrf'] ?? jar.dnb_csrf;
    if (csrf && !('x-csrf-token' in extra)) headers['x-csrf-token'] = csrf;
  }
  const r = await fetch(u, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    redirect: 'manual',
  });
  for (const c of r.headers.getSetCookie()) {
    const [pair] = c.split(';');
    const i = pair.indexOf('=');
    const k = pair.slice(0, i);
    const v = pair.slice(i + 1);
    if (!v || /max-age=0|expires=thu, 01 jan 1970/i.test(c)) delete jar[k];
    else jar[k] = v;
  }
  const text = await r.text();
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    json = undefined;
  }
  return { status: r.status, body: json, text, headers: r.headers, location: r.headers.get('location') };
}
/** A WebSocket the way a page at `origin` would open it. Written by hand, because fetch and WebSocket set these headers themselves. */
const HELLO = Buffer.from([0x81, 0x82, 0, 0, 0, 0, 0x68, 0x69]); // one frame: "hi"
function webSocket(host, origin) {
  const cookie = Object.entries(state.jars[host] ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
  return new Promise((resolve) => {
    let got = '';
    const s = connect(
      { host: 'access.stack.test', port: 443, servername: host, ALPNProtocols: ['http/1.1'], timeout: 10_000 },
      () => {
        s.write(
          `GET /live HTTP/1.1\r\nHost: ${host}\r\nCookie: ${cookie}\r\nOrigin: ${origin}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ZG8gbm90IGJlbGlldmUhIQ==\r\n\r\n`,
        );
      },
    );
    const end = () => {
      s.destroy();
      resolve(got);
    };
    let sent = false;
    s.on('data', (d) => {
      got += d.toString('latin1');
      if (!got.startsWith('HTTP/1.1 101')) {
        if (got.includes('\r\n\r\n')) end();
        return;
      }
      if (!sent && got.includes('\r\n\r\n')) {
        sent = true;
        s.write(HELLO);
      } else if (got.endsWith(HELLO.toString('latin1'))) end();
    });
    s.on('timeout', end);
    s.on('error', (e) => {
      got += e.message;
      end();
    });
    s.on('close', end);
  });
}
const get = (url) => req('GET', url);
/** For the log: never the whole answer, which may hold a secret. */
const said = (r) => `${r.status} ${r.body?.error?.code ?? ''} ${r.body?.error?.message ?? r.body?.message ?? ''}`;
const post = (url, body = {}) => req('POST', url, body);

function totp(secret, at = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret.toUpperCase()) if (ch !== '=') bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(
    Array.from({ length: Math.floor(bits.length / 8) }, (_, i) => Number.parseInt(bits.slice(i * 8, i * 8 + 8), 2)),
  );
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const h = createHmac('sha1', key).update(msg).digest();
  const off = h[h.length - 1] & 0xf;
  return ((h.readUInt32BE(off) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0');
}
/** A code from a time step not used yet: the API refuses a code twice. */
async function freshCode(secret) {
  const stepNow = Math.floor(Date.now() / 30_000);
  if (state.lastStep !== undefined && stepNow <= state.lastStep)
    await sleep((state.lastStep + 1) * 30_000 - Date.now() + 500);
  state.lastStep = Math.floor(Date.now() / 30_000);
  return totp(secret);
}

/** Does the gateway hand out a certificate for this name? (The TLS handshake alone, with SNI.) */
const handshake = (servername) =>
  new Promise((resolve) => {
    const s = connect({ host: 'access.stack.test', port: 443, servername, timeout: 15_000 }, () => {
      const cn = s.getPeerCertificate()?.subjectaltname ?? '';
      s.end();
      resolve({ ok: true, cn });
    });
    s.on('error', (e) => resolve({ ok: false, error: e.code ?? e.message }));
    s.on('timeout', () => {
      s.destroy();
      resolve({ ok: false, error: 'timeout' });
    });
  });
/** Refused by the gateway itself: the TCP connection worked, then TLS failed. Not a name or a connection that failed. */
const refusedByTheGateway = (r) =>
  !r.ok && !['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET', 'timeout'].includes(r.error);
/** Can a TCP connection be opened at all? (Any service, any protocol.) */
const tcpOpen = (host, port) =>
  new Promise((resolve) => {
    const s = tcp({ host, port, timeout: 5000 }, () => {
      s.destroy();
      resolve(true);
    });
    s.on('error', () => resolve(false));
    s.on('timeout', () => {
      s.destroy();
      resolve(false);
    });
  });
/** Sent to the console to sign in, not shown anything of the app. */
const toConsole = (r) =>
  r.status >= 300 &&
  r.status < 400 &&
  (r.location ?? '').startsWith(`${CONSOLE}/`) &&
  !r.text.includes('"served":"wiki"');

/** Portal → app origin /__dnb/start → console /api/portal/launch/confirm → app origin /__dnb/finish → the page. */
async function openApp(appId, path = '/') {
  const acc = await post(`/api/portal/apps/${appId}/access`, { next: path });
  if (acc.status !== 201) return { acc };
  let url = acc.body.launch.url;
  let r = await get(url);
  for (let i = 0; i < 6 && r.status >= 300 && r.status < 400 && r.location; i++) {
    url = new URL(r.location, url).href;
    r = await get(url);
  }
  return { acc, page: r, url };
}

if (step === 'outside') {
  console.log('\n== From the internet, before anyone signs in');
  // nosemgrep: react-insecure-request -- on purpose: the drill checks that plain http leads to https
  const plain = await fetch('http://access.stack.test/login', { redirect: 'manual' });
  check(
    'plain http is sent to https',
    [301, 308].includes(plain.status) && plain.headers.get('location') === `${CONSOLE}/login`,
    `${plain.status} ${plain.headers.get('location')}`,
  );
  const page = await get('/login');
  check(
    "the console answers over https with a certificate from the drill's authority",
    page.status === 200 && /<html/i.test(page.text),
    page.status,
  );
  check(
    'it is sent with HSTS',
    /max-age=\d{7,}/.test(page.headers.get('strict-transport-security') ?? ''),
    page.headers.get('strict-transport-security'),
  );
  for (const p of ['/metrics', '/internal/v1/peer', '/internal/x']) {
    const r = await get(p);
    check(
      `${p} is not reachable through the gateway`,
      r.status === 404 && !/dnb_|process_cpu/.test(r.text),
      `${r.status} ${r.text.slice(0, 120)}`,
    );
  }
  const unknown = await handshake(`nosuch.${APPS}`);
  check(
    'no certificate for an app that does not exist (the API says no to the gateway)',
    refusedByTheGateway(unknown),
    JSON.stringify(unknown),
  );
  const other = await handshake('www.example.org');
  check('no certificate for a name that is not ours', refusedByTheGateway(other), JSON.stringify(other));
  check('the gateway is reachable (so the next two mean something)', await tcpOpen('access.stack.test', 443));
  check('the API itself is not reachable from outside', !(await tcpOpen('api', 8080)));
  check('nor the database', !(await tcpOpen('postgres', 5432)));
  const anon = await get('/api/users');
  check('the admin API needs a session', anon.status === 401, anon.status);
}

if (step === 'setup') {
  console.log('\n== The first admin accepts the invitation and sets up an authenticator app');
  await get('/api/auth/session');
  const acc = await post('/api/auth/accept-invite', {
    token: process.env.INVITE_TOKEN,
    password: process.env.ADMIN_PASSWORD,
  });
  must('the invitation is accepted', acc.status === 200, said(acc));
  const first = await get('/api/auth/session');
  must('accepting it signs the admin in', first.body?.user?.email === process.env.ADMIN_EMAIL, first.text);
  const en = await post('/api/auth/mfa/enroll', {});
  must(
    'authenticator setup starts (the invitation proves who it is)',
    en.status === 200 && !!en.body?.secret,
    said(en),
  );
  state.secret = en.body.secret;
  const ok = await post('/api/auth/mfa/enroll/verify', { code: await freshCode(state.secret) });
  must('the first code confirms it', ok.status === 200, said(ok));
  await post('/api/auth/logout', {});
  await get('/api/auth/session');
  const login = await post('/api/auth/login', { email: process.env.ADMIN_EMAIL, password: process.env.ADMIN_PASSWORD });
  must('signing in again asks for the code', login.status === 200 && login.body?.mfaRequired === true, said(login));
  const wrong = await post('/api/auth/mfa', { code: totp(state.secret, Date.now() - 600_000) });
  check('an old code is refused', wrong.status >= 400, wrong.status);
  const again = await post('/api/auth/mfa', { code: await freshCode(state.secret) });
  must('the current code signs in', again.status === 200, said(again));
  const me = await get('/api/auth/session');
  must("the session is the admin's", me.body?.user?.email === process.env.ADMIN_EMAIL, me.text);

  console.log('\n== A connector group, and a token to deploy two connectors');
  const g = await post('/api/connector-groups', { name: 'Office', location: 'Drill' });
  must('the group is created', g.status < 300, said(g));
  state.group = g.body.id;
  const t = await post(`/api/connector-groups/${state.group}/enrollment-token`, { replicas: 2 });
  must('a token for two registrations', t.status < 300 && /^dnbenroll_/.test(t.body?.token ?? ''), said(t));
  writeFileSync('/work/token', t.body.token);
  save();
}

if (step === 'access') {
  console.log('\n== The two connectors registered from inside the private network');
  let online = [];
  for (let i = 0; i < 60; i++) {
    const r = await get('/api/connectors');
    online = (r.body?.items ?? []).filter((c) => c.connector_group_id === state.group && c.status === 'healthy');
    if (online.length >= 2) break;
    await sleep(2000);
  }
  must('both are healthy', online.length === 2, JSON.stringify(online).slice(0, 400));

  console.log('\n== Publishing the private app, and opening it through the gateway and a connector');
  const app = await post('/api/apps', {
    name: 'Team wiki',
    appType: 'web',
    protocol: 'http',
    internalHost: 'wiki.corp.internal',
    internalPort: 8080,
    publicAlias: 'wiki',
    sensitivity: 'low',
    connectorGroupId: state.group,
  });
  must(
    'the app is registered (its signing secret shown once)',
    app.status < 300 && !!app.body?.signingSecret,
    said(app),
  );
  const pol = await post('/api/policies', {
    name: 'Everyone → wiki',
    effect: 'allow',
    subjects: { everyone: true },
    targets: { applications: [app.body.id] },
    conditions: { minAuthStrength: 'mfa' },
  });
  must('a policy lets people in', pol.status < 300, said(pol));
  const pub = await post(`/api/apps/${app.body.id}/publish`);
  must('the app is published', pub.status < 300, said(pub));
  const probe = await post(`/api/apps/${app.body.id}/test-connectivity`);
  check('a connector reaches its address', probe.status < 300 && probe.body?.ok === true, said(probe));

  const cert = await handshake(`wiki.${APPS}`);
  check(
    "the app's own address has a certificate",
    cert.ok && (cert.cn.includes(`wiki.${APPS}`) || (!!process.env.WILDCARD_CERT && cert.cn.includes(`*.${APPS}`))),
    JSON.stringify(cert),
  );
  const anon = await fetch(`https://wiki.${APPS}/`, { redirect: 'manual' });
  const anonR = { status: anon.status, location: anon.headers.get('location'), text: await anon.text() };
  check(
    "without signing in, the app's address sends people to the console",
    toConsole(anonR),
    `${anonR.status} ${anonR.location} ${anonR.text.slice(0, 200)}`,
  );

  const { acc, page } = await openApp(app.body.id, '/hello?x=1');
  must('the portal lets the admin in', acc.status === 201, said(acc));
  must(
    'the app answers, through the connector',
    page.status === 200 && page.body?.served === 'wiki',
    `${page.status} ${page.text.slice(0, 300)}`,
  );
  const seen = page.body;
  const h = seen.headers;
  const live = await webSocket(`wiki.${APPS}`, `https://wiki.${APPS}`);
  check(
    'a WebSocket to the app opens and carries bytes both ways',
    live.startsWith('HTTP/1.1 101') && live.endsWith(HELLO.toString('latin1')),
    live,
  );
  const evil = await webSocket(`wiki.${APPS}`, 'https://evil.example');
  check("a page on another site can't open one", evil.startsWith('HTTP/1.1 403'), evil);
  check('the app gets the right path', seen.url === '/hello?x=1', seen.url);
  const odd = await get(`https://wiki.${APPS}/a%2Fb//c;v=1?next=%2Fx&y=%5C`);
  check(
    'an unusual path arrives exactly as sent',
    odd.body?.url === '/a%2Fb//c;v=1?next=%2Fx&y=%5C',
    `${odd.status} ${odd.body?.url ?? odd.text.slice(0, 200)}`,
  );
  const large = { text: 'x'.repeat(3_000_000) };
  const up = await post(`https://wiki.${APPS}/upload`, large);
  check(
    'a large upload arrives whole',
    up.body?.bodySha === createHash('sha256').update(JSON.stringify(large)).digest('hex'),
    `${up.status} ${up.text.slice(0, 200)}`,
  );
  check(
    'the app is told who it is',
    h['x-dnb-user-email'] === process.env.ADMIN_EMAIL && h['x-dnb-auth-strength'] === 'mfa',
    JSON.stringify(h),
  );
  const canonical = [
    h['x-dnb-timestamp'],
    h['x-dnb-user-id'],
    h['x-dnb-user-email'],
    h['x-dnb-group-ids'],
    h['x-dnb-groups'],
    h['x-dnb-auth-strength'],
    h['x-dnb-access'],
    h['x-dnb-session'],
    seen.method,
    seen.url,
    h['x-dnb-content-sha256'],
    h['x-dnb-principal-type'],
    h['x-dnb-agent-id'] ?? '',
    h['x-dnb-request-id'],
    h['x-dnb-user-name'],
    h['x-dnb-agent-name'] ?? '',
  ].join('\n');
  check(
    'the identity headers carry a valid signature (the app can verify them with its secret)',
    h['x-dnb-signature'] === 'v1=' + createHmac('sha256', app.body.signingSecret).update(canonical).digest('hex'),
    h['x-dnb-signature'],
  );
  check(
    'the body hash matches',
    h['x-dnb-content-sha256'] === createHash('sha256').update('').digest('hex'),
    h['x-dnb-content-sha256'],
  );
  check(
    "no DNB cookie reaches the app (not even the app session's own)",
    !/(^|;\s*)(__Host-|__Secure-)?dnb_/i.test(h.cookie ?? ''),
    h.cookie,
  );
  const own = await req('GET', `https://wiki.${APPS}/metrics`);
  check(
    "an app keeps a /metrics of its own (only the console's is private)",
    own.status === 200 && JSON.parse(own.text).url === '/metrics',
    `${own.status} ${own.text.slice(0, 120)}`,
  );
  const forged = await req('GET', `https://wiki.${APPS}/hello`, undefined, {
    'x-dnb-user-email': 'ceo@stack.test',
    'x-dnb-signature': 'v1=00',
  });
  check(
    'headers a person sends are replaced, not passed on',
    forged.status === 200 &&
      forged.body?.headers?.['x-dnb-user-email'] === process.env.ADMIN_EMAIL &&
      forged.body?.headers?.['x-dnb-signature'] !== 'v1=00',
    forged.text.slice(0, 300),
  );
  const post2 = await req('POST', `https://wiki.${APPS}/form`, { a: 1 });
  check(
    'a request body goes through, and is hashed',
    post2.status === 200 &&
      post2.body?.headers?.['x-dnb-content-sha256'] ===
        createHash('sha256')
          .update(JSON.stringify({ a: 1 }))
          .digest('hex') &&
      post2.body?.bodySha === post2.body?.headers?.['x-dnb-content-sha256'],
    post2.text.slice(0, 300),
  );

  console.log('\n== The connector refuses addresses it must never reach');
  const meta = await post('/api/apps', {
    name: 'Metadata',
    appType: 'web',
    protocol: 'http',
    internalHost: 'metadata.corp.internal',
    internalPort: 80,
    publicAlias: 'meta',
    sensitivity: 'low',
    connectorGroupId: state.group,
  });
  must('an app whose name resolves to the cloud metadata address', meta.status < 300, meta.text);
  const mp = await post(`/api/apps/${meta.body.id}/test-connectivity`);
  check(
    'the connector does not dial 169.254.169.254',
    mp.body?.ok === false &&
      /connector refused: target resolves to a link-local\/metadata or reserved address/.test(mp.body?.message ?? ''),
    said(mp),
  );

  console.log('\n== Signing out ends access to the app');
  await post('/api/auth/logout', {});
  const after = await req('GET', `https://wiki.${APPS}/hello`);
  check(
    "the app's address sends people to sign in again",
    toConsole(after),
    `${after.status} ${after.location} ${after.text.slice(0, 200)}`,
  );
}

if (step === 'code') {
  console.log('\n== The person opens the link the device agent printed, signed in, and gets the code');
  await get('/api/auth/session');
  await post('/api/auth/login', { email: process.env.ADMIN_EMAIL, password: process.env.ADMIN_PASSWORD });
  must('signed in', (await post('/api/auth/mfa', { code: await freshCode(state.secret) })).status === 200);
  const r = await post('/api/portal/devices/enrollments', {
    challenge: new URL(process.env.LINK).searchParams.get('enroll'),
  });
  must('the portal shows a code', r.status === 201 && !!r.body?.code, said(r));
  writeFileSync('/work/code', r.body.code);
  save();
}

if (failures) {
  console.log(`\n${failures} check(s) FAILED`);
  process.exit(1);
}
