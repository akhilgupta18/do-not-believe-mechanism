import type { AppDeps } from '../app.ts';
import type { Config } from '../config.ts';
import { systemDb, type Db } from '../db/index.ts';
import { AppError } from '../lib/errors.ts';
import { installationTenantId } from './tenant.ts';
import { assess, openReleases, type ReleaseInfo } from '../lib/releases.ts';
import { VERSION } from '../lib/version.ts';

/**
 * Is this version still good? The answer comes from the signed release file (lib/releases.ts), which an administrator
 * imports, or the API fetches when the operator sets DNB_UPDATE_URL. Without that setting nothing is contacted. The
 * request carries nothing about this installation.
 */
/** Release information older than this may miss a vulnerability: say so. */
export const STALE_DAYS = 60;
const MAX_BYTES = 800_000;
const CHECK_HOURS = 12;

type Cfg = Pick<Config, 'releaseKeys' | 'updateUrl'>;
const get = async (db: Db, name: string) =>
  (await systemDb(db).one<{ state: string }>(`SELECT state FROM instance_state WHERE name = $1`, [name]))?.state;
const put = (db: Db, name: string, state: string) =>
  systemDb(db).query(
    `INSERT INTO instance_state (name, state) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET state = EXCLUDED.state, changed_at = now()`,
    [name, state],
  );

/** The stored release information. Verified again, so what an older or newer version stored is never trusted blindly. */
export async function currentReleases(db: Db, config: Cfg): Promise<ReleaseInfo | null> {
  const file = await get(db, 'releases');
  if (!file) return null;
  try {
    return openReleases(file, config.releaseKeys);
  } catch {
    return null;
  }
}

/** Store a release file if it is genuine and not older than the one we have (an old one could hide a newer advisory). */
export async function storeReleases(
  db: Db,
  config: Cfg,
  file: string,
  now = new Date(),
): Promise<{ info: ReleaseInfo; changed: boolean }> {
  db = systemDb(db); // instance_state: installation-wide
  const info = openReleases(file, config.releaseKeys);
  if (Date.parse(info.generatedAt) > now.getTime() + 24 * 3_600_000)
    throw new AppError(
      'VALIDATION_FAILED',
      'This release file is dated in the future. Check the clock of this server.',
    );
  return db.tx(async (t) => {
    await t.query(`INSERT INTO instance_state (name, state) VALUES ('releases', '') ON CONFLICT (name) DO NOTHING`);
    await t.query(`SELECT 1 FROM instance_state WHERE name = 'releases' FOR UPDATE`);
    const have = await currentReleases(t, config);
    const age = have ? Date.parse(info.generatedAt) - Date.parse(have.generatedAt) : 1;
    if (age < 0)
      throw new AppError(
        'CONFLICT',
        `This release file (${info.generatedAt.slice(0, 10)}) is older than the one already imported (${have!.generatedAt.slice(0, 10)}).`,
      );
    if (age > 0) await put(t, 'releases', file);
    return { info, changed: age > 0 };
  });
}

async function download(url: string): Promise<string> {
  // nosemgrep: dnb-server-request -- the release file's address, set by the operator; its signature is checked
  const res = await fetch(url, {
    headers: { 'user-agent': 'dnb', accept: 'application/json, application/octet-stream' },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok || !res.body) throw new Error(`the server answered HTTP ${res.status}`);
  const chunks: Uint8Array[] = [];
  let n = 0;
  for await (const c of res.body as unknown as AsyncIterable<Uint8Array>) {
    n += c.length;
    if (n > MAX_BYTES) throw new Error('the file is too large');
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** Fetch now. The result is remembered, so the console can show why a check fails. */
export async function checkNow(d: Pick<AppDeps, 'db' | 'config'>): Promise<{ ok: boolean; error: string | null }> {
  d = { ...d, db: systemDb(d.db) }; // instance_state: installation-wide
  let error: string | null = null;
  try {
    await storeReleases(d.db, d.config, await download(d.config.updateUrl!));
  } catch (e) {
    const x = e as Error & { cause?: Error };
    error = (
      e instanceof AppError ? e.message : `Could not fetch the release file: ${x.cause?.message || x.message}`
    ).slice(0, 300);
  }
  await put(d.db, 'release_check', JSON.stringify({ error }));
  return { ok: !error, error };
}

export async function lastCheck(db: Db): Promise<{ at: string; error: string | null } | null> {
  db = systemDb(db); // instance_state: installation-wide
  const r = await db.one<{ state: string; changed_at: Date }>(
    `SELECT state, changed_at FROM instance_state WHERE name = 'release_check' AND state <> ''`,
  );
  return r
    ? { at: new Date(r.changed_at).toISOString(), error: (JSON.parse(r.state) as { error: string | null }).error }
    : null;
}

/**
 * Background: fetch twice a day if configured, keep the gauge current, and write one audit event per organization (which
 * the alert channels follow) the first time an advisory applies to the running version. Remembered for good: during a
 * rolling upgrade old and new replicas would otherwise report and clear it in turns.
 */
export async function updateSweep(
  d: Pick<AppDeps, 'db' | 'config' | 'audit' | 'metrics'>,
  version = VERSION,
): Promise<string[]> {
  d = { ...d, db: systemDb(d.db) }; // instance_state: installation-wide
  if (d.config.updateUrl) {
    await d.db.query(
      `INSERT INTO instance_state (name, state, changed_at) VALUES ('release_check', '', 'epoch') ON CONFLICT (name) DO NOTHING`,
    );
    const mine = await d.db.query(
      `UPDATE instance_state SET changed_at = now() WHERE name = 'release_check' AND changed_at < now() - make_interval(hours => $1) RETURNING name`,
      [CHECK_HOURS],
    );
    if (mine.length) await checkNow(d);
  }
  const info = await currentReleases(d.db, d.config);
  const found = info ? assess(version, info).advisories : [];
  d.metrics.knownVulnerabilities.set(found.length);
  if (!found.length) return [];
  return d.db.tx(async (t) => {
    await t.query(
      `INSERT INTO instance_state (name, state) VALUES ('release_alerts', '[]') ON CONFLICT (name) DO NOTHING`,
    );
    const told = JSON.parse(
      (await t.one<{ state: string }>(`SELECT state FROM instance_state WHERE name = 'release_alerts' FOR UPDATE`))!
        .state,
    ) as string[];
    const fresh = found.filter((a) => !told.includes(a.id));
    if (!fresh.length) return [];
    // Only to the organization that runs the installation: others can't upgrade it, and shouldn't learn what is open.
    const op = await installationTenantId(t, d.config.operatorTenant);
    const to = await t.query<{ id: string }>(`SELECT id FROM tenants WHERE status = 'active' AND id = $1`, [op]);
    if (!to.length) return []; // nobody to tell yet: told once that organization exists
    await put(t, 'release_alerts', JSON.stringify([...told, ...fresh.map((a) => a.id)]));
    for (const { id } of to) {
      for (const a of fresh) {
        await d.audit.record(
          {
            tenantId: id,
            actor: { type: 'system', label: 'update-check' },
            action: 'system.vulnerable_version',
            result: 'failure',
            target: { type: 'advisory', id: a.id, label: a.id },
            reason: `${a.summary} (${a.severity}). ${a.fixed ? `Upgrade from ${version} to ${a.fixed} or later.` : (a.action ?? 'There is no fixed version yet.')}`,
          },
          t,
        );
      }
    }
    return fresh.map((a) => a.id);
  });
}

/** For the console. `null` release information: nothing imported yet. */
export async function updateStatus(db: Db, config: Cfg, now = new Date()) {
  db = systemDb(db); // instance_state: installation-wide
  const info = await currentReleases(db, config);
  const days = info ? Math.floor((now.getTime() - Date.parse(info.generatedAt)) / 86_400_000) : null;
  return {
    version: VERSION,
    ...(info ? assess(VERSION, info) : { latest: null, newer: [], supported: null, advisories: [] }),
    information: info
      ? { generatedAt: info.generatedAt, ageDays: Math.max(0, days!), stale: days! > STALE_DAYS }
      : null,
    automatic: !!config.updateUrl,
    lastCheck: config.updateUrl ? await lastCheck(db) : null,
  };
}
