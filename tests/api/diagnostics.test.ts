import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:tls';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { createScrubber, parseDotEnv, secretsFrom } from '../../apps/api/src/lib/scrub.ts';
import { VERSION } from '../../apps/api/src/lib/version.ts';
import { diagnose, diagnosticsCommand, renderReport, SETTINGS } from '../../apps/api/src/services/diagnostics.ts';
import { createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

describe('what is removed from a support bundle', () => {
  const scrub = createScrubber({
    salt: 's',
    secrets: { POSTGRES_PASSWORD: 'p@ss word/1', DNB_METRICS_TOKEN: 'plainword', SHORT: 'abc' },
  });
  it.each([
    [
      'a known secret, also encoded for a URL',
      'a p@ss word/1 b p%40ss%20word%2F1 c plainword',
      'a [POSTGRES_PASSWORD] b [POSTGRES_PASSWORD] c [DNB_METRICS_TOKEN]',
    ],
    ['a database URL', 'postgres://dnb:hunter22@db:5432/dnb', 'postgres://[removed]@db:5432/dnb'],
    [
      'an invitation link',
      '"inviteUrl":"https://a.example.com/accept-invite#token=abcDEF123"',
      '"inviteUrl":"https://a.example.com/accept-invite?[removed]"',
    ],
    [
      'a query string',
      '"url":"/api/auth/oidc/callback?code=1&state=2","x":1',
      '"url":"/api/auth/oidc/callback?[removed]","x":1',
    ],
    ['a header', 'authorization: Bearer abcdefgh.123', 'authorization: [removed]'],
    ['a secret field', '{"clientSecret":"x\\"y","user":"u"}', '{"clientSecret":"[removed]","user":"u"}'],
    [
      'JSON inside a string',
      String.raw`"msg":"body {\"password\":\"hunter2\",\"a\":1}"`,
      String.raw`"msg":"body {\"password\":\"[removed]\",\"a\":1}"`,
    ],
    [
      'a setting in YAML or an object',
      "password: hunter2 { apiKey: 'k1' }",
      'password: [removed] { apiKey: [removed] }',
    ],
    ['an SQL statement', "ALTER ROLE dnb PASSWORD 'hunter2';", 'ALTER ROLE dnb PASSWORD [removed];'],
    ['cookies, all of them', 'set-cookie: a=1; b=2\nnext', 'set-cookie: [removed]\nnext'],
    ['an assignment', "password='a b' token=xyz; next", 'password=[removed] token=[removed]; next'],
    ['a token in a sentence', 'sent Bearer abcdefgh.123 twice', 'sent Bearer [removed] twice'],
    ['our tokens', 'dnbc_abcdefghijklmnopqrstuvwxyz', '[removed]'],
    ['a random string', `x ${'aB3'.repeat(15)} y`, 'x [removed] y'],
    [
      'a key',
      '-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\nrest',
      '[key or certificate removed]\nrest',
    ],
    ['a key whose end is missing', 'x -----BEGIN EC PRIVATE KEY-----\nAAA', 'x [key or certificate removed]'],
    ['an emergency password', 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY', '[removed]'],
  ])('%s', (_n, input, output) => expect(scrub(input)).toBe(output));

  it('replaces people and public addresses by stand-ins that stay the same within a bundle', () => {
    const t = scrub('Ada.L@corp.example 203.0.113.7 ada.l@corp.example 2a02:8070::17 10.0.0.5 ::1 fd00::1 0.0.0.0 ::');
    expect(t).toMatch(
      /^(person-[0-9a-f]{8}@corp\.example) (public-ip-[0-9a-f]{8}) \1 public-ip-[0-9a-f]{8} 10\.0\.0\.5 ::1 fd00::1 0\.0\.0\.0 ::$/,
    );
    expect(scrub(t)).toBe(t); // the report is cleaned twice
    expect(createScrubber({ salt: 'other' })('ada.l@corp.example')).not.toBe(scrub('ada.l@corp.example'));
  });

  it('also finds an address written for a URL', () =>
    expect(scrub('GET /users/ada%40corp.example/x')).toMatch(/^GET \/users\/person-[0-9a-f]{8}@corp\.example\/x$/));
  it('a hostile log line does not keep it busy', () => {
    const n = 200_000;
    const start = Date.now();
    for (const x of [
      'a',
      'secret',
      '"secret ',
      '/',
      'a:',
      'a.',
      'a@a-',
      'a%40',
      '-----BEGIN A-----',
      'a+',
      'secret = ',
      'aB3',
      '\\"',
      '\\"token',
      '?',
      '1.',
      "password '",
    ])
      scrub(x.repeat(n / x.length));
    expect(Date.now() - start).toBeLessThan(5000);
  });

  it('keeps what support needs', () => {
    for (const s of [
      '{"level":"error","time":"2026-12-03T09:53:13.123Z","reqId":"0b7e4a52-6d5c-4a39-9a38-5f0a1f2b3c4d","code":"ECONNREFUSED","userId":"usr_0123456789abcdef0123456789abcdef"}',
      'at handler (/app/node_modules/@fastify/websocket/lib/very/long/path/to/some/module/index.js:12:34)',
      'Node v26.1.0 PostgreSQL 16.4 abc SHORT',
      `image@sha256:${'ab12'.repeat(16)}`,
      '09:53:13 028_email_alerts.sql',
      'at verify (/app/apps/api/src/lib/token.ts:12:34)',
      'password authentication failed for user dnb',
      '{"tokenTtl":900,"mfaRequired":true}',
    ])
      expect(scrub(s)).toBe(s);
  });

  it('finds the secrets in a .env file as Docker Compose reads it', () => {
    const env = parseDotEnv(
      '# c\nA_KEY=abc+/=   # why\nB_PASSWORD="with # and space"\nCONSOLE_HOST=x.example\nDNB_ENCRYPTION_KEYS_PREVIOUS=one11111, two22222\nEMPTY_TOKEN=\nDATABASE_URL=postgres://u:p%40ss@h/d\n',
    );
    expect(secretsFrom(env)).toEqual({
      A_KEY: 'abc+/=',
      B_PASSWORD: 'with # and space',
      DNB_ENCRYPTION_KEYS_PREVIOUS: 'one11111',
      DNB_ENCRYPTION_KEYS_PREVIOUS_2: 'two22222',
      DATABASE_URL: 'p%40ss',
      DATABASE_URL_password: 'p@ss',
    });
  });
});

describe('the diagnostics report', () => {
  let h: Harness;
  const run = (env: Record<string, string> = {}) =>
    diagnose({ db: h.db, config: h.config, env, askApi: false, checkPublicUrl: false });
  beforeAll(async () => {
    h = await createHarness({ backupMaxAgeHours: 26 });
    const c = new FakeConnector(h.app);
    await c.register(h.enrollmentToken);
    await c.heartbeat();
  });
  afterAll(async () => {
    await h?.close();
  });

  it('describes the installation, shows no secret, and finds what is wrong', async () => {
    const r = await run({
      DNB_ENCRYPTION_KEY: 'x'.repeat(44),
      PUBLIC_URL: 'https://a.example',
      DNB_BAKUP_MAX_AGE_HOURS: 'typo-value',
    });
    const t = renderReport(r);
    expect(t).toContain(`DNB API ${VERSION}`);
    expect(t).toContain('DNB_ENCRYPTION_KEY is set (44 characters)');
    expect(t).not.toContain('xxxx');
    expect(t).toContain('PUBLIC_URL: https://a.example');
    expect(t).not.toContain('typo-value');
    expect(r.warnings).toContain('Unknown setting DNB_BAKUP_MAX_AGE_HOURS: a typo, or from another version');
    expect(t).toMatch(/migrations: \d+ applied, last \d{3}_/);
    expect(t).toContain('tenant isolation: enforced');
    expect(t).toContain(', 0 unreadable');
    expect(t).toContain('test-connector');
    expect(r.problems).toEqual(['No good database backup in the last 26 hours']);
    expect(r.sections.flatMap((s) => s.lines).filter((l) => l.startsWith('could not check'))).toEqual([]);
  });

  it('a wrong encryption key, and migrations from another version, are named', async () => {
    await asOwner(h.db, (t) => t.query(`INSERT INTO schema_migrations (name) VALUES ('999_future.sql')`));
    await asOwner(h.db, (t) => t.query(`DELETE FROM schema_migrations WHERE name = '001_schema.sql'`));
    const r = await diagnose({
      db: h.db,
      config: { ...h.config, encryptionKey: Buffer.alloc(32, 7) },
      env: {},
      askApi: false,
      checkPublicUrl: false,
    });
    expect(r.problems.join()).toContain('DNB_ENCRYPTION_KEY is not the key this database was encrypted with');
    expect(r.warnings.join()).toContain('1 migrations are not applied yet');
    expect(r.warnings.join()).toContain('used by a newer version');
    expect(await h.db.one(`SELECT 1 FROM schema_migrations WHERE name = '001_schema.sql'`)).toBeUndefined(); // it only looks
  });

  it('without a database or with invalid settings the rest of the report is still there', async () => {
    const r = await diagnose({
      config: { ...h.config, databaseUrl: 'postgres://u:p@127.0.0.1:1/d', port: 1 },
      env: {},
      checkPublicUrl: false,
    });
    expect(r.problems.join('\n')).toMatch(/does not answer on \/healthz[\s\S]*database is not reachable/);
    expect(r.sections.map((s) => s.title)).toEqual(['Version', 'Settings', 'API', 'Database']);
  });

  it('looks at the certificate of the public address: trust and expiry; an address nobody answers is a warning', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'dnb-cert-'));
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-keyout',
        join(dir, 'k.pem'),
        '-out',
        join(dir, 'c.pem'),
        '-subj',
        '/CN=localhost',
        '-days',
        '5',
      ],
      { stdio: 'ignore' },
    );
    const server = createServer(
      { key: readFileSync(join(dir, 'k.pem')), cert: readFileSync(join(dir, 'c.pem')) },
      (s) => s.end(),
    );
    rmSync(dir, { recursive: true });
    await new Promise<void>((r) => server.listen(0, 'localhost', r));
    const publicUrl = `https://localhost:${(server.address() as { port: number }).port}`;
    const look = () => diagnose({ db: h.db, config: { ...h.config, publicUrl }, env: {}, askApi: false });
    const up = await look();
    await new Promise((r) => server.close(r));
    expect(up.warnings.join('\n')).toMatch(
      /certificate of https:\/\/localhost:\d+ is not trusted: .*\n.*expires in [45] days/,
    );
    expect((await look()).warnings.join('\n')).toContain(
      `${publicUrl} cannot be reached from inside the API container`,
    );
  });

  it('reports what outgoing connections and backups say', async () => {
    await h.db.query(
      `UPDATE identity_providers SET last_test_result = '{"ok":false,"error":"Could not reach the identity provider"}' WHERE id = (SELECT id FROM identity_providers WHERE kind <> 'local' AND deleted_at IS NULL LIMIT 1)`,
    );
    await h.db.query(
      `INSERT INTO email_settings (tenant_id, host, port, security, from_address, from_name, last_error) SELECT id, 'mail.example', 587, 'starttls', 'a@b.example', 'A', 'refused' FROM tenants LIMIT 1`,
    );
    await asOwner(h.db, (t) =>
      t.query(
        `INSERT INTO backup_runs (started_at, finished_at, ok, error) VALUES (now(), now() - interval '1 hour', true, NULL), (now(), now(), false, 'bucket full')`,
      ),
    );
    const r = await run();
    expect(r.warnings).toContain('mail server mail.example:587 is failing: refused');
    expect(r.warnings).toContain('The last backup failed: bucket full');
    expect(r.problems.join()).not.toContain('backup');
  });

  it('as a command: a cleaned report even without a database, and nothing for an unknown command', async () => {
    const env = {
      DNB_ENCRYPTION_KEY: 'x',
      DATABASE_URL: 'postgres://dnb:hunter22@127.0.0.1:1/dnb',
      DNB_BOOTSTRAP_ADMIN_EMAIL: 'ada@corp.example',
      DNB_DIAGNOSTICS_SALT: 's',
    };
    const t = (await diagnosticsCommand(['report', '--api-stopped'], async () => '', env))!;
    expect(t).toContain('The database is not reachable');
    expect(t).toMatch(/person-[0-9a-f]{8}@corp\.example/);
    expect(t).not.toContain('hunter22');
    expect(await diagnosticsCommand(['scrub'], async () => 'A_TOKEN=swordfish\n---- log ----\nx swordfish', {})).toBe(
      'x [A_TOKEN]',
    );
    expect(await diagnosticsCommand(['scrub'], async () => 'plain', {})).toBe('plain');
    expect(await diagnosticsCommand([], async () => '', {})).toBeNull();
  });

  it('knows every setting the API reads (or a real one would be called a typo)', () => {
    const dir = resolve('apps/api/src');
    const code = (readdirSync(dir, { recursive: true }) as string[])
      .filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))
      .map((f) => readFileSync(join(dir, f), 'utf8'))
      .join('\n');
    const used = new Set(
      [...code.matchAll(/(?:process\.env\.|env(?:Number|Flag)\('|\bkey\(')([A-Z][A-Z0-9_]+)/g)].map((m) => m[1]!),
    );
    used.delete('DNB_DIAGNOSTICS_SALT');
    expect([...used].filter((n) => !SETTINGS.includes(n))).toEqual([]);
    expect(SETTINGS.filter((n) => !used.has(n))).toEqual([]);
  });

  it('the command cleans a log, with the secrets of the .env sent before it', () => {
    const out = execFileSync(process.execPath, ['apps/api/src/db/diagnose-cli.ts', 'scrub'], {
      input: 'POSTGRES_PASSWORD=swordfish\n---- log ----\nlogin with swordfish\n',
      encoding: 'utf8',
    });
    expect(out).toBe('login with [POSTGRES_PASSWORD]\n');
  });
});
