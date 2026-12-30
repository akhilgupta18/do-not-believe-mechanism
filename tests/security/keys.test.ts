/**
 * Key management (enterprise plan, step 5): envelope encryption with per-tenant data keys, KEK
 * providers (local, Vault Transit), rotation and crypto-shredding.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { Client, createHarness, FakeConnector, testDb, type Harness } from '../helpers/harness.ts';
import { migrate } from '../../apps/api/src/db/index.ts';
import {
  KeyDestroyedError,
  Keyring,
  LocalKeyProvider,
  SECRET_COLUMNS,
  vaultAddress,
  VaultTransitProvider,
  type KeyProvider,
} from '../../apps/api/src/services/keys.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';

const OP = 'op_'.padEnd(48, 'k');
const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let fc: FakeConnector;
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  fc?.stop();
  await h?.close();
});

async function proxiedSignature() {
  const c = new Client(h.app);
  await c.login('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  const r = await c.openApp('app_grafana');
  expect(r.page?.status).toBe(200);
  return fc.served.at(-1)!.headers!['x-dnb-signature'];
}
const appSecret = async () =>
  (await h.db.one<{ v: string }>(`SELECT signing_secret_enc AS v FROM applications WHERE id = 'app_grafana'`))!.v;

describe('envelope encryption', () => {
  it("secrets are encrypted under the tenant's data key, bound to tenant and purpose", async () => {
    const ct = await appSecret();
    expect(ct).toMatch(/^v1\.dk_[0-9a-f]+\./);
    const dk = await h.db.one<{ scope: string; status: string; wrapped_key: string }>(
      `SELECT scope, status, wrapped_key FROM data_keys WHERE id = $1`,
      [ct.split('.')[1]],
    );
    expect(dk).toMatchObject({ scope: T, status: 'active' });
    const keys = h.app.deps.keys;
    expect(await keys.decrypt(T, 'app.signing_secret', ct)).toHaveLength(43);
    await expect(keys.decrypt('tnt_someone_else', 'app.signing_secret', ct)).rejects.toThrow(/does not belong/);
    await expect(keys.decrypt(T, 'idp.client_secret', ct)).rejects.toThrow(); // moved to another field: GCM authentication fails
    expect(await proxiedSignature()).toMatch(/^v1=/);
  });

  it('unwrapped data keys are cached: the KEK provider is called once, not per decrypt', async () => {
    let unwraps = 0;
    const inner = new LocalKeyProvider(h.config.encryptionKey);
    const counting: KeyProvider = {
      name: 'counting',
      currentKekId: () => inner.currentKekId(),
      wrap: (k, c) => inner.wrap(k, c),
      unwrap: (w, id, c) => {
        unwraps++;
        return inner.unwrap(w, id, c);
      },
    };
    const k = new Keyring(h.db, counting);
    const ct = await appSecret();
    for (let i = 0; i < 50; i++) await k.decrypt(T, 'app.signing_secret', ct);
    expect(unwraps).toBe(1);
  });
});

describe('rotation', () => {
  it('tenant key rotation re-encrypts every secret, destroys the old key, and nothing breaks', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const before = (await admin.get('/api/settings/encryption')).body.activeVersion as number;
    const oldId = (await appSecret()).split('.')[1];
    const r = await admin.post('/api/settings/encryption/rotate');
    expect(r.status).toBe(200);
    expect(r.body.version).toBe(before + 1);
    expect(r.body.reencrypted).toBeGreaterThan(0);
    const active = (await h.db.one<{ id: string }>(`SELECT id FROM data_keys WHERE scope = $1 AND status = 'active'`, [
      T,
    ]))!.id;
    for (const c of SECRET_COLUMNS) {
      const stale = await h.db.query(
        `SELECT 1 FROM ${c.table} WHERE tenant_id = $1 AND ${c.column} IS NOT NULL AND ${c.column} NOT LIKE $2`,
        [T, `v1.${active}.%`],
      );
      expect(stale.length, `${c.table}.${c.column}`).toBe(0);
    }
    // The old key is retired, not destroyed: a replica may still have written with it moments ago.
    expect((await h.db.one<{ status: string }>(`SELECT status FROM data_keys WHERE id = $1`, [oldId]))!.status).toBe(
      'retired',
    );
    // Simulate such a straggler, then sweep: it is re-encrypted, and only then is the old key destroyed.
    const plain = await h.app.deps.keys.decrypt(T, 'app.signing_secret', await appSecret());
    const oldKeyring = new Keyring(h.db, h.app.deps.keys.provider);
    (oldKeyring as unknown as { current: Map<string, { id: string; at: number }> }).current.set(T, {
      id: oldId!,
      at: Date.now(),
    });
    await h.db.query(`UPDATE applications SET signing_secret_enc = $1 WHERE id = 'app_wiki'`, [
      await oldKeyring.encrypt(T, 'app.signing_secret', plain),
    ]);
    expect(await h.app.deps.keys.sweepRetired(0)).toEqual({ reencrypted: 1, destroyed: 1, failed: [], by: { [T]: 1 } });
    expect(await h.db.one(`SELECT status, wrapped_key FROM data_keys WHERE id = $1`, [oldId])).toEqual({
      status: 'destroyed',
      wrapped_key: null,
    });
    expect(await proxiedSignature()).toMatch(/^v1=/); // app signing secret
    const alice = new Client(h.app);
    await alice.login('alice'); // MFA (TOTP secret) still verifies
    expect((await alice.get('/api/auth/session')).body.user.email).toBe('alice@demo.dnb.local');
  });

  it('KEK rotation (local): re-wrap with a new master key, after which the old one can be removed', async () => {
    const k1 = h.config.encryptionKey;
    const k2 = randomBytes(32);
    const during = new Keyring(h.db, new LocalKeyProvider(k2, [k1]));
    const r = await during.rotateKek();
    expect(r.rewrapped).toBeGreaterThan(0);
    expect(r.kekId).toBe(await new LocalKeyProvider(k2).currentKekId());
    expect(
      (await h.db.query(`SELECT 1 FROM data_keys WHERE status <> 'destroyed' AND kek_id <> $1`, [r.kekId])).length,
    ).toBe(0);
    const after = new Keyring(h.db, new LocalKeyProvider(k2)); // old KEK gone
    expect(await after.decrypt(T, 'app.signing_secret', await appSecret())).toHaveLength(43);
    const without = new Keyring(h.db, new LocalKeyProvider(randomBytes(32)));
    await expect(without.decrypt(T, 'app.signing_secret', await appSecret())).rejects.toThrow(/not configured/);
    await new Keyring(h.db, new LocalKeyProvider(k1, [k2])).rotateKek(); // restore for the other tests
  });
});

describe('HashiCorp Vault Transit provider', () => {
  let vault: Server;
  let addr = '';
  let calls: string[] = [];
  const versions: Buffer[] = [randomBytes(32)];
  beforeAll(async () => {
    // Minimal Transit API: versioned AES-GCM keys, associated_data bound, token required.
    vault = createServer((req, res) => {
      let raw = '';
      req.on('data', (d) => (raw += d));
      req.on('end', () => {
        if (req.headers['x-vault-token'] !== 'root-token') {
          res.writeHead(403);
          return res.end(JSON.stringify({ errors: ['permission denied'] }));
        }
        const send = (data: object) => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ data }));
        };
        const body = raw ? JSON.parse(raw) : {};
        calls.push(`${req.method} ${req.url}`);
        if (req.url === '/v1/transit/keys/dnb') return send({ latest_version: versions.length });
        if (req.url === '/v1/transit/encrypt/dnb') {
          const v = versions.length;
          const iv = randomBytes(12);
          const c = createCipheriv('aes-256-gcm', versions[v - 1]!, iv);
          c.setAAD(Buffer.from(body.associated_data, 'base64'));
          const ct = Buffer.concat([c.update(Buffer.from(body.plaintext, 'base64')), c.final()]);
          return send({ ciphertext: `vault:v${v}:${Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64')}` });
        }
        if (req.url === '/v1/transit/decrypt/dnb') {
          const [, v, b64] = /^vault:v(\d+):(.+)$/.exec(body.ciphertext)!;
          const buf = Buffer.from(b64!, 'base64');
          try {
            const d = createDecipheriv('aes-256-gcm', versions[Number(v) - 1]!, buf.subarray(0, 12));
            d.setAAD(Buffer.from(body.associated_data, 'base64'));
            d.setAuthTag(buf.subarray(12, 28));
            return send({ plaintext: Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString('base64') });
          } catch {
            res.writeHead(400);
            return res.end(JSON.stringify({ errors: ['cipher: message authentication failed'] }));
          }
        }
        res.writeHead(404);
        res.end('{}');
      });
    });
    await new Promise<void>((r) => vault.listen(0, '127.0.0.1', () => r()));
    addr = `http://127.0.0.1:${(vault.address() as { port: number }).port}`;
  });
  afterAll(() => vault?.close());

  it('wraps data keys in Vault (never stored in clear), rotates the Vault key and re-wraps', async () => {
    const { db, drop } = await testDb();
    try {
      await migrate(db);
      await db.enableRls();
      await db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_vault', 'Vault Co', 'vault-co')`);
      const provider = new VaultTransitProvider({ addr, token: 'root-token', key: 'dnb' });
      const keys = new Keyring(db, provider);
      const ct = await keys.encrypt('tnt_vault', 'idp.client_secret', 'super-secret');
      expect(await keys.decrypt('tnt_vault', 'idp.client_secret', ct)).toBe('super-secret');
      const dk = await db.one<{ wrapped_key: string; kek_id: string }>(
        `SELECT wrapped_key, kek_id FROM data_keys WHERE scope = 'tnt_vault'`,
      );
      expect(dk).toMatchObject({ kek_id: 'vault:dnb:v1' });
      expect(dk!.wrapped_key).toMatch(/^vault:v1:/);
      versions.push(randomBytes(32)); // `vault write -f transit/keys/dnb/rotate`
      expect(await keys.rotateKek()).toEqual({ rewrapped: 1, kekId: 'vault:dnb:v2', unreadable: [] });
      expect(await new Keyring(db, provider).decrypt('tnt_vault', 'idp.client_secret', ct)).toBe('super-secret');
      await expect(
        new Keyring(db, new VaultTransitProvider({ addr, token: 'wrong', key: 'dnb' })).decrypt(
          'tnt_vault',
          'idp.client_secret',
          ct,
        ),
      ).rejects.toThrow(/403/);
      expect(calls.some((c) => c.includes('/encrypt/dnb'))).toBe(true);
    } finally {
      await drop();
    }
  });
});

describe('crypto-shredding (tenant offboarding)', () => {
  it("destroys a suspended tenant's keys: its secrets become unreadable; others are unaffected; guarded", async () => {
    const op = (url: string, payload?: object) =>
      h.app.inject({ method: 'POST', url, payload, headers: { authorization: `Bearer ${OP}` } });
    const t = await createTenant(h.db, {
      name: 'Leaving Co',
      slug: 'leaving',
      adminEmail: 'it@leaving.test',
      actor: 'test',
    });
    const ct = await h.app.deps.keys.encrypt(t.tenantId, 'integration.secret', 'their-secret');
    expect((await op(`/platform/v1/tenants/${t.tenantId}/crypto-shred`, { confirmSlug: 'leaving' })).statusCode).toBe(
      409,
    ); // not suspended
    await h.app.inject({
      method: 'PATCH',
      url: `/platform/v1/tenants/${t.tenantId}`,
      payload: { status: 'suspended' },
      headers: { authorization: `Bearer ${OP}` },
    });
    expect((await op(`/platform/v1/tenants/${t.tenantId}/crypto-shred`, { confirmSlug: 'wrong' })).statusCode).toBe(
      400,
    );
    const r = await op(`/platform/v1/tenants/${t.tenantId}/crypto-shred`, { confirmSlug: 'leaving' });
    expect(r.json().dataKeysDestroyed).toBeGreaterThan(0);
    await expect(h.app.deps.keys.decrypt(t.tenantId, 'integration.secret', ct)).rejects.toBeInstanceOf(
      KeyDestroyedError,
    );
    await expect(
      new Keyring(h.db, h.app.deps.keys.provider).decrypt(t.tenantId, 'integration.secret', ct),
    ).rejects.toBeInstanceOf(KeyDestroyedError);
    expect(await h.app.deps.keys.decrypt(T, 'app.signing_secret', await appSecret())).toHaveLength(43);
    const audit = await h.db.one<{ action: string }>(
      `SELECT action FROM audit_events WHERE tenant_id = $1 AND action = 'tenant.crypto_shredded'`,
      [t.tenantId],
    );
    expect(audit?.action).toBe('tenant.crypto_shredded');
  });
});

describe('the way to Vault', () => {
  const provider = (addr: string) => new VaultTransitProvider({ addr, token: 't', key: 'dnb' });
  it('is https, or stays on this computer', () => {
    for (const ok of [
      'https://vault.example.com:8200',
      'http://127.0.0.1:8200',
      'http://localhost:8200/',
      'http://[::1]:8200',
    ])
      expect(() => vaultAddress(ok), ok).not.toThrow();
    for (const bad of [
      'http://vault.example.com:8200',
      'http://10.0.0.5:8200',
      'http://localhost.evil.example',
      'ftp://localhost',
    ])
      expect(() => provider(bad), bad).toThrow(/must start with https/);
    expect(() => provider('vault:8200')).toThrow(/https/);
    expect(() => provider('vault')).toThrow(/not an address/);
    expect(() => provider('https://user:pw@vault.example.com')).toThrow(/without a password/);
  });
  it('the token is not taken along to another address', async () => {
    let asked = 0;
    const elsewhere = createServer((_q, r) => {
      asked++;
      r.end('{"data":{"latest_version":1}}');
    });
    await new Promise<void>((r) => elsewhere.listen(0, '127.0.0.1', r));
    const to = `http://127.0.0.1:${(elsewhere.address() as { port: number }).port}/`;
    const vault = createServer((_q, r) => r.writeHead(307, { location: to }).end());
    await new Promise<void>((r) => vault.listen(0, '127.0.0.1', r));
    const p = provider(`http://127.0.0.1:${(vault.address() as { port: number }).port}`);
    await expect(p.currentKekId()).rejects.toThrow();
    await expect(p.wrap(Buffer.alloc(32), 'c')).rejects.toThrow();
    expect(asked).toBe(0);
    vault.close();
    elsewhere.close();
  });
});
