import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { newId } from '../lib/crypto.ts';

/**
 * Key management: envelope encryption with a pluggable key-encryption key (KEK) provider.
 *
 *   KEK (provider: local env key, or HashiCorp Vault Transit; AWS/GCP KMS plug in here)
 *    └─ wraps per-tenant DATA KEYS (versioned; stored only wrapped, in `data_keys`)
 *        └─ encrypt secrets at rest (AES-256-GCM)
 *
 * Ciphertext: `v1.<dataKeyId>.<iv>.<tag>.<ct>`; AAD = `<dataKeyId>|<purpose>` so a ciphertext
 * cannot be moved to another field (or tenant: different key).
 *
 *  - KEK rotation re-wraps data keys only (no data rewritten).
 *  - Tenant key rotation creates a new data key version and re-encrypts that tenant's secrets; the
 *    old key is retired, then destroyed by `sweepRetired` once unreferenced (grace period for replicas).
 *  - Crypto-shredding destroys a tenant's data keys: every secret it had becomes unrecoverable.
 * Unwrapped data keys are cached in memory for 10 minutes (KMS calls stay off the hot path).
 */
export interface KeyProvider {
  readonly name: string;
  /** Identifier of the KEK new wraps use (e.g. `local:3f9a…`, `vault:dnb:v4`). */
  currentKekId(): Promise<string>;
  wrap(dataKey: Buffer, context: string): Promise<{ wrapped: string; kekId: string }>;
  unwrap(wrapped: string, kekId: string, context: string): Promise<Buffer>;
}

const gcm = {
  seal(key: Buffer, plain: Buffer, aad: string): string {
    const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', key, iv); c.setAAD(Buffer.from(aad));
    const ct = Buffer.concat([c.update(plain), c.final()]);
    return [iv, c.getAuthTag(), ct].map((b) => b.toString('base64url')).join('.');
  },
  open(key: Buffer, sealed: string, aad: string): Buffer {
    const [iv, tag, ct] = sealed.split('.');
    if (!iv || !tag || ct === undefined) throw new Error('malformed ciphertext');
    const d = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'), { authTagLength: 16 }); d.setAAD(Buffer.from(aad)); d.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()]);
  },
};

/** KEKs from the environment: DNB_ENCRYPTION_KEY (current) + DNB_ENCRYPTION_KEYS_PREVIOUS (comma-separated, for rotation). */
export class LocalKeyProvider implements KeyProvider {
  readonly name = 'local';
  private keys = new Map<string, Buffer>();
  private current: string;
  constructor(current: Buffer, previous: Buffer[] = []) {
    const id = (k: Buffer) => `local:${createHash('sha256').update(k).digest('hex').slice(0, 16)}`;
    this.current = id(current);
    for (const k of [current, ...previous]) this.keys.set(id(k), k);
  }
  async currentKekId() { return this.current; }
  async wrap(dataKey: Buffer, context: string) { return { wrapped: gcm.seal(this.keys.get(this.current)!, dataKey, context), kekId: this.current }; }
  async unwrap(wrapped: string, kekId: string, context: string) {
    const k = this.keys.get(kekId);
    if (!k) throw new Error(`KEK ${kekId} is not configured (add it to DNB_ENCRYPTION_KEYS_PREVIOUS until all data keys are re-wrapped)`);
    return gcm.open(k, wrapped, context);
  }
}

/**
 * HashiCorp Vault Transit (the KEK never leaves Vault). Rotate with `vault write -f transit/keys/<name>/rotate`,
 * then `npm run keys -- rotate-kek` re-wraps every data key with the newest version.
 */
export class VaultTransitProvider implements KeyProvider {
  readonly name = 'vault-transit';
  private o: { addr: string; token: string; key: string; mount?: string; namespace?: string; fetchImpl?: typeof fetch };
  constructor(o: { addr: string; token: string; key: string; mount?: string; namespace?: string; fetchImpl?: typeof fetch }) { this.o = o; }
  private async call(path: string, body: object) {
    const r = await (this.o.fetchImpl ?? fetch)(`${this.o.addr.replace(/\/$/, '')}/v1/${this.o.mount ?? 'transit'}/${path}`, {
      method: 'POST', headers: { 'x-vault-token': this.o.token, 'content-type': 'application/json', ...(this.o.namespace ? { 'x-vault-namespace': this.o.namespace } : {}) },
      body: JSON.stringify(body), signal: AbortSignal.timeout(5000),
    });
    const j = await r.json().catch(() => ({})) as { data?: Record<string, unknown>; errors?: string[] };
    if (!r.ok) throw new Error(`Vault transit ${path}: HTTP ${r.status} ${(j.errors ?? []).join('; ')}`);
    return j.data ?? {};
  }
  async currentKekId() {
    const r = await (this.o.fetchImpl ?? fetch)(`${this.o.addr.replace(/\/$/, '')}/v1/${this.o.mount ?? 'transit'}/keys/${this.o.key}`, { headers: { 'x-vault-token': this.o.token, ...(this.o.namespace ? { 'x-vault-namespace': this.o.namespace } : {}) }, signal: AbortSignal.timeout(5000) });
    const j = await r.json().catch(() => ({})) as { data?: { latest_version?: number }; errors?: string[] };
    // Never guess a version on an error: a wrong "current KEK" would make rotate-kek re-wrap (or skip) the wrong keys.
    if (!r.ok || typeof j.data?.latest_version !== 'number') throw new Error(`Vault transit keys/${this.o.key}: HTTP ${r.status} ${(j.errors ?? []).join('; ')}`.trim());
    return `vault:${this.o.key}:v${j.data.latest_version}`;
  }
  async wrap(dataKey: Buffer, context: string) {
    const d = await this.call(`encrypt/${this.o.key}`, { plaintext: dataKey.toString('base64'), associated_data: Buffer.from(context).toString('base64') });
    const ct = String(d.ciphertext); const v = /^vault:v(\d+):/.exec(ct)?.[1] ?? '1';
    return { wrapped: ct, kekId: `vault:${this.o.key}:v${v}` };
  }
  async unwrap(wrapped: string, _kekId: string, context: string) {
    const d = await this.call(`decrypt/${this.o.key}`, { ciphertext: wrapped, associated_data: Buffer.from(context).toString('base64') });
    return Buffer.from(String(d.plaintext), 'base64');
  }
}

/** Every encrypted column (for re-encryption, status and crypto-shredding). */
export const SECRET_COLUMNS = [
  { table: 'users', column: 'mfa_secret_enc', purpose: 'user.mfa_secret', key: 'id' },
  { table: 'users', column: 'mfa_pending_secret_enc', purpose: 'user.mfa_pending', key: 'id' },
  { table: 'identity_providers', column: 'client_secret_enc', purpose: 'idp.client_secret', key: 'id' },
  { table: 'tenant_device_cas', column: 'key_enc', purpose: 'device_ca.key', key: 'tenant_id' },
  { table: 'audit_sinks', column: 'auth_header_enc', purpose: 'audit_sink.auth_header', key: 'id' },
  { table: 'audit_sinks', column: 'signing_secret_enc', purpose: 'audit_sink.signing_secret', key: 'id' },
  { table: 'alert_channels', column: 'webhook_url_enc', purpose: 'alert_channel.webhook_url', key: 'id' },
  { table: 'email_settings', column: 'password_enc', purpose: 'email.password', key: 'tenant_id' },
  { table: 'signal_integrations', column: 'secret_enc', purpose: 'integration.secret', key: 'id' },
  { table: 'applications', column: 'signing_secret_enc', purpose: 'app.signing_secret', key: 'id' },
] as const;
export type SecretPurpose = (typeof SECRET_COLUMNS)[number]['purpose'] | 'oidc.state';

const SYSTEM = '_system';
export class KeyDestroyedError extends Error { constructor() { super('The encryption key for this data was destroyed (crypto-shredded).'); } }

export class Keyring {
  private cache = new Map<string, { key: Buffer; at: number; checked?: number }>();
  private current = new Map<string, { id: string; at: number }>();
  private owners = new Map<string, string>();
  private static TTL = 10 * 60_000;
  private db: Db;
  readonly provider: KeyProvider;
  constructor(db: Db, provider: KeyProvider) { this.db = db; this.provider = provider; }

  private ctx(scope: string, version: number) { return `dnb-dek|${scope}|${version}`; }

  /** The active data key for a scope (tenant id or system), creating version 1 on first use. */
  private async active(scope: string): Promise<{ id: string; key: Buffer }> {
    const c = this.current.get(scope);
    if (c && Date.now() - c.at < 30_000) { const k = await this.byId(c.id); return { id: c.id, key: k }; }
    let row = await asSystem(() => this.db.one<{ id: string }>(`SELECT id FROM data_keys WHERE scope = $1 AND status = 'active' ORDER BY version DESC LIMIT 1`, [scope]));
    if (!row) {
      // A crypto-shredded tenant (keys destroyed, none active) never silently gets a fresh key.
      const shredded = await asSystem(() => this.db.one(`SELECT 1 FROM data_keys WHERE scope = $1 AND status = 'destroyed'`, [scope]));
      if (shredded) throw new KeyDestroyedError();
      row = { id: await this.create(scope, true) };
    }
    this.current.set(scope, { id: row.id, at: Date.now() });
    return { id: row.id, key: await this.byId(row.id) };
  }

  /** `first`: only version 1. Two replicas that start together on a new database both find none; the slower one must take the
   *  other's key, not make a version 2 that retires it. */
  private async create(scope: string, first = false): Promise<string> {
    return asSystem(async () => {
      const prev = await this.db.one<{ v: number | null }>(`SELECT max(version) AS v FROM data_keys WHERE scope = $1`, [scope]);
      const version = first ? 1 : (prev?.v ?? 0) + 1;
      // Rotating the key of a crypto-shredded organization would make it able to store secrets again.
      if (!first && !await this.db.one(`SELECT 1 FROM data_keys WHERE scope = $1 AND status = 'active'`, [scope]) && await this.db.one(`SELECT 1 FROM data_keys WHERE scope = $1 AND status = 'destroyed'`, [scope])) throw new KeyDestroyedError();
      const dek = randomBytes(32);
      const { wrapped, kekId } = await this.provider.wrap(dek, this.ctx(scope, version));
      const id = newId('dk');
      const ins = await this.db.query<{ id: string }>(`INSERT INTO data_keys (id, scope, tenant_id, version, wrapped_key, kek_id, status) VALUES ($1,$2,$3,$4,$5,$6,'active')
                                    ON CONFLICT (scope, version) DO NOTHING RETURNING id`, [id, scope, scope === SYSTEM ? null : scope, version, wrapped, kekId]);
      if (!ins.length) { // another replica created it concurrently
        return (await this.db.one<{ id: string }>(`SELECT id FROM data_keys WHERE scope = $1 AND version = $2`, [scope, version]))!.id;
      }
      await this.db.query(`UPDATE data_keys SET status = 'retired', retired_at = now() WHERE scope = $1 AND version < $2 AND status = 'active'`, [scope, version]);
      this.cache.set(id, { key: dek, at: Date.now() });
      return id;
    });
  }

  private async byId(id: string): Promise<Buffer> {
    const hit = this.cache.get(id);
    if (hit && Date.now() - hit.at < Keyring.TTL) {
      // Other replicas may have destroyed this key (crypto-shred): re-check its status cheaply every
      // few seconds, so a shred takes effect cluster-wide within seconds, not after the cache TTL.
      if (Date.now() - (hit.checked ?? hit.at) < 10_000) return hit.key;
      const st = await asSystem(() => this.db.one<{ status: string }>(`SELECT status FROM data_keys WHERE id = $1`, [id]));
      if (!st || st.status === 'destroyed') { this.cache.delete(id); throw new KeyDestroyedError(); }
      hit.checked = Date.now();
      return hit.key;
    }
    const r = await asSystem(() => this.db.one<{ scope: string; version: number; wrapped_key: string | null; kek_id: string; status: string }>(`SELECT scope, version, wrapped_key, kek_id, status FROM data_keys WHERE id = $1`, [id]));
    if (!r) throw new Error('unknown data key');
    if (r.status === 'destroyed' || !r.wrapped_key) throw new KeyDestroyedError();
    const key = await this.provider.unwrap(r.wrapped_key, r.kek_id, this.ctx(r.scope, r.version));
    this.cache.set(id, { key, at: Date.now() });
    return key;
  }

  async encrypt(tenantId: string | null, purpose: SecretPurpose, plain: string): Promise<string> {
    const { id, key } = await this.active(tenantId ?? SYSTEM);
    return `v1.${id}.${gcm.seal(key, Buffer.from(plain, 'utf8'), `${id}|${purpose}`)}`;
  }

  async decrypt(tenantId: string | null, purpose: SecretPurpose, env: string): Promise<string> {
    const m = /^v1\.(dk_[0-9a-f]+)\.(.+)$/.exec(env);
    if (!m) throw new Error('malformed ciphertext');
    // A data key's scope never changes: remember it (no DB round trip per decrypt on hot paths).
    let scope = this.owners.get(m[1]!);
    if (!scope) {
      scope = (await asSystem(() => this.db.one<{ scope: string }>(`SELECT scope FROM data_keys WHERE id = $1`, [m[1]])))?.scope;
      if (this.owners.size > 50_000) this.owners.clear();   // asked again when needed
      if (scope) this.owners.set(m[1]!, scope);
    }
    const owner = scope ? { scope } : undefined;
    // A ciphertext can only be opened in the scope that owns its key (defence against row swapping).
    if (!owner || owner.scope !== (tenantId ?? SYSTEM)) throw new Error('ciphertext does not belong to this tenant');
    return gcm.open(await this.byId(m[1]!), m[2]!, `${m[1]}|${purpose}`).toString('utf8');
  }

  /**
   * Derive a stable system secret (e.g. replica-to-replica HMAC key) from the FIRST system data key: replicas that started
   * before and after a new version must agree on it.
   */
  async systemSecret(label: string): Promise<Buffer> {
    await this.active(SYSTEM);                  // creates it on first use
    const first = await asSystem(() => this.db.one<{ id: string }>(`SELECT id FROM data_keys WHERE scope = $1 AND status <> 'destroyed' ORDER BY version LIMIT 1`, [SYSTEM]));
    return createHmac('sha256', await this.byId(first!.id)).update(label).digest();
  }

  /** Re-wrap every data key whose KEK is not the provider's current one (KEK rotation). */
  async rotateKek(): Promise<{ rewrapped: number; kekId: string }> {
    const kekId = await this.provider.currentKekId();
    return asSystem(async () => {
      const rows = await this.db.query<{ id: string; scope: string; version: number; wrapped_key: string; kek_id: string }>(`SELECT id, scope, version, wrapped_key, kek_id FROM data_keys WHERE status <> 'destroyed' AND kek_id <> $1`, [kekId]);
      for (const r of rows) {
        const dek = await this.provider.unwrap(r.wrapped_key, r.kek_id, this.ctx(r.scope, r.version));
        const w = await this.provider.wrap(dek, this.ctx(r.scope, r.version));
        await this.db.query(`UPDATE data_keys SET wrapped_key = $2, kek_id = $3, rewrapped_at = now() WHERE id = $1 AND status <> 'destroyed' AND wrapped_key = $4`, [r.id, w.wrapped, w.kekId, r.wrapped_key]);   // destroyed meanwhile: stays destroyed
      }
      return { rewrapped: rows.length, kekId };
    });
  }

  /** New data key version for a tenant, then re-encrypt all its secrets with it. */
  /** The new key is in place whatever happens next: a secret that can't be read is counted, not a reason to fail the rest. */
  async rotateTenant(tenantId: string): Promise<{ version: number; reencrypted: number; unreadable: number }> {
    const id = await this.create(tenantId);
    this.current.set(tenantId, { id, at: Date.now() });
    const { reencrypted, unreadable } = await this.reencryptCounting(tenantId);
    const v = await asSystem(() => this.db.one<{ version: number }>(`SELECT version FROM data_keys WHERE id = $1`, [id]));
    return { version: v!.version, reencrypted, unreadable };
  }

  /** Re-encrypt every secret of a tenant that is not under its active key. */
  async reencryptTenant(tenantId: string): Promise<number> {
    const { reencrypted: n, unreadable } = await this.reencryptCounting(tenantId);
    if (unreadable) throw new Error(`${unreadable} secret(s) could not be decrypted (${n} others were re-encrypted)`);
    return n;
  }

  private async reencryptCounting(tenantId: string): Promise<{ reencrypted: number; unreadable: number }> {
    const { id: activeId } = await this.active(tenantId);
    let n = 0; let unreadable = 0;
    await asSystem(async () => {
      for (const c of SECRET_COLUMNS) {
        const rows = await this.db.query<{ k: string; v: string }>(`SELECT ${c.key} AS k, ${c.column} AS v FROM ${c.table} WHERE tenant_id = $1 AND ${c.column} IS NOT NULL AND ${c.column} NOT LIKE $2`, [tenantId, `v1.${activeId}.%`]);
        for (const r of rows) {
          // One unreadable value must not hold back the organization's other secrets: skip it, report at the end.
          let plain: string;
          try { plain = await this.decrypt(tenantId, c.purpose, r.v); } catch { unreadable++; continue; }
          await this.db.query(`UPDATE ${c.table} SET ${c.column} = $3 WHERE tenant_id = $1 AND ${c.key} = $2 AND ${c.column} = $4`, [tenantId, r.k, await this.encrypt(tenantId, c.purpose, plain), r.v]);
          n++;
        }
      }
    });
    return { reencrypted: n, unreadable };
  }

  /**
   * Retired data keys stay decryptable for a grace period: other replicas may still encrypt with a
   * key they cached as "active" just before a rotation. The sweep re-encrypts such stragglers and
   * destroys a retired key only once it is older than the grace period AND no secret references it.
   */
  async sweepRetired(graceMinutes = 10): Promise<{ reencrypted: number; destroyed: number; failed: string[] }> {
    const scopes = await asSystem(() => this.db.query<{ scope: string }>(`SELECT DISTINCT scope FROM data_keys WHERE status = 'retired' AND scope <> $1`, [SYSTEM]));
    let reencrypted = 0; let destroyed = 0; const failed: string[] = [];
    for (const { scope } of scopes) {
      // One unreadable secret (corrupted, or under a key no longer configured) must not stop the clean-up of
      // every other organization: report it and go on. Its keys stay as long as something still references them.
      try { reencrypted += await this.reencryptTenant(scope); }
      catch (e) {
        failed.push(scope);
        console.error(JSON.stringify({ level: 'error', msg: 'could not re-encrypt some secrets of an organization; its retired keys are kept', tenantId: scope, error: (e as Error).message }));
      }
      const old = await asSystem(() => this.db.query<{ id: string }>(`SELECT id FROM data_keys WHERE scope = $1 AND status = 'retired' AND retired_at <= now() - make_interval(mins => $2)`, [scope, graceMinutes]));
      for (const k of old) {
        let referenced = false;
        for (const c of SECRET_COLUMNS) {
          if (await asSystem(() => this.db.one(`SELECT 1 FROM ${c.table} WHERE tenant_id = $1 AND ${c.column} LIKE $2 LIMIT 1`, [scope, `v1.${k.id}.%`]))) { referenced = true; break; }
        }
        if (referenced) continue;
        await asSystem(() => this.db.query(`UPDATE data_keys SET status = 'destroyed', wrapped_key = NULL, destroyed_at = now() WHERE id = $1 AND status = 'retired'`, [k.id]));
        this.cache.delete(k.id); destroyed++;
      }
    }
    return { reencrypted, destroyed, failed };
  }

  /** Destroy all of a tenant's data keys: every secret it had becomes permanently unreadable. */
  async cryptoShred(tenantId: string): Promise<number> {
    const r = await asSystem(() => this.db.query(`UPDATE data_keys SET status = 'destroyed', wrapped_key = NULL, destroyed_at = now() WHERE scope = $1 AND status <> 'destroyed' RETURNING id`, [tenantId]));
    for (const row of r as { id: string }[]) this.cache.delete(row.id);
    this.current.delete(tenantId);
    return r.length;
  }

  /** Can every data key still be unwrapped? If not, the configured key is not the one this database was encrypted with. */
  async verify(): Promise<{ total: number; unreadable: number; error?: string }> {
    const rows = await asSystem(() => this.db.query<{ scope: string; version: number; wrapped_key: string; kek_id: string }>(`SELECT scope, version, wrapped_key, kek_id FROM data_keys WHERE status <> 'destroyed' AND wrapped_key IS NOT NULL`));
    let unreadable = 0; let error: string | undefined;
    for (const r of rows) {
      try { await this.provider.unwrap(r.wrapped_key, r.kek_id, this.ctx(r.scope, r.version)); } catch (e) { unreadable++; error ??= (e as Error).message; }
    }
    return { total: rows.length, unreadable, error };
  }

  async status() {
    return asSystem(async () => {
      const keys = await this.db.query<{ scope: string; version: number; status: string; kek_id: string; created_at: string }>(`SELECT scope, version, status, kek_id, created_at FROM data_keys ORDER BY scope, version`);
      return { provider: this.provider.name, currentKek: await this.provider.currentKekId(), dataKeys: keys };
    });
  }
}

/** Provider from the environment: DNB_KMS_PROVIDER = local (default) | vault-transit. */
export function providerFromEnv(currentKey: Buffer): KeyProvider {
  const kind = process.env.DNB_KMS_PROVIDER ?? 'local';
  if (kind === 'vault-transit') {
    const addr = process.env.DNB_VAULT_ADDR, token = process.env.DNB_VAULT_TOKEN, key = process.env.DNB_VAULT_TRANSIT_KEY;
    if (!addr || !token || !key) throw new Error('DNB_KMS_PROVIDER=vault-transit needs DNB_VAULT_ADDR, DNB_VAULT_TOKEN and DNB_VAULT_TRANSIT_KEY');
    return new VaultTransitProvider({ addr, token, key, mount: process.env.DNB_VAULT_TRANSIT_MOUNT, namespace: process.env.DNB_VAULT_NAMESPACE });
  }
  if (kind !== 'local') throw new Error(`Unknown DNB_KMS_PROVIDER "${kind}". Supported: local, vault-transit (AWS/GCP KMS: implement KeyProvider in services/keys.ts).`);
  const prev = (process.env.DNB_ENCRYPTION_KEYS_PREVIOUS ?? '').split(',').map((s) => s.trim()).filter(Boolean).map((s) => Buffer.from(s, 'base64'));
  if (prev.some((k) => k.length !== 32)) throw new Error('DNB_ENCRYPTION_KEYS_PREVIOUS must be comma-separated 32-byte base64 keys');
  return new LocalKeyProvider(currentKey, prev);
}
