import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { gunzipSync, gzipSync } from 'node:zlib';
import { Reader, type Response } from 'mmdb-lib';
import type { Config } from '../config.ts';
import { systemDb, type Db } from '../db/index.ts';
import { embeddedIPv4, isPrivateAddress } from '../lib/ssrf.ts';

/**
 * Which country an address belongs to, for organizations whose proxy doesn't say it. The operator names a file in the MaxMind
 * format (DNB_GEO_DB: DB-IP Lite, GeoLite2 and others): a path, or an https address that DNB asks twice a day. Fetched once for
 * all replicas and kept in the database, so that a restart without the internet still knows it. Nothing about the installation or
 * its visitors is sent anywhere: the lookup happens here.
 */
const MAX_FILE = 64 * 1024 * 1024;
const MAX_UNPACKED = 256 * 1024 * 1024;
const CHECK_HOURS = 12;
/** Networks change hands slowly; after this long, say that the file is old. */
export const OLD_DAYS = 90;

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');
const isGzip = (b: Buffer) => b[0] === 0x1f && b[1] === 0x8b;
type Entry = Response & { country?: { iso_code?: unknown } | string; country_code?: unknown };

export class Countries {
  private reader?: Reader<Entry>;
  private loaded = '';
  /** What the file calls itself, and when it was made. */
  about: { name: string; builtAt: Date } | null = null;

  get ready(): boolean {
    return !!this.reader;
  }

  /** Read a file; throws with a reason if it isn't one with countries. The one before stays in use then. */
  static open(file: Buffer): { reader: Reader<Entry>; name: string; builtAt: Date } {
    if (file.length > MAX_FILE) throw new Error('the file is too large');
    const raw = isGzip(file) ? gunzipSync(file, { maxOutputLength: MAX_UNPACKED }) : file;
    let reader: Reader<Entry>;
    try {
      reader = new Reader<Entry>(raw);
    } catch {
      throw new Error('this is not a file in the MaxMind format (.mmdb)');
    }
    const name = String(reader.metadata.databaseType ?? '').slice(0, 80);
    // A file of cities or networks has the country too; one without any would leave everybody without a country, unnoticed.
    if (
      // eslint-disable-next-line sonarjs/no-hardcoded-ip -- four well-known addresses to try the file with; nothing connects to them
      !['8.8.8.8', '1.1.1.1', '193.0.6.139', '2001:67c:2e8:22::c100:68b'].some((ip) => {
        try {
          return !!codeOf(reader.get(ip));
        } catch {
          return false;
        }
      })
    )
      throw new Error(`"${name}" has no countries in it`);
    return { reader, name, builtAt: new Date(reader.metadata.buildEpoch) };
  }

  use(file: Buffer): void {
    const v = sha(file);
    if (v === this.loaded) return;
    const o = Countries.open(file);
    this.reader = o.reader;
    this.about = { name: o.name, builtAt: o.builtAt };
    this.loaded = v;
  }

  countryOf(ip: string): string | undefined {
    if (!this.reader || isPrivateAddress(ip)) return undefined;
    try {
      return codeOf(this.reader.get(embeddedIPv4(ip) ?? ip));
    } catch {
      return undefined;
    }
  }

  /** Every ten minutes and at the start. Never throws: without a country, rules about countries behave as they say. */
  async sweep(d: { db: Db; config: Pick<Config, 'geoDb'> }, now = new Date()): Promise<void> {
    const from = d.config.geoDb;
    if (!from) return;
    try {
      if (!/^https?:\/\//.test(from)) {
        await this.fromDisk(from);
        return;
      }
      await this.fetched(systemDb(d.db), from, now);
    } catch (e) {
      console.error('country file not read', (e as Error).message);
    }
  }

  private seenOnDisk = '';
  private async fromDisk(path: string): Promise<void> {
    const s = await stat(path);
    const v = `${s.mtimeMs}:${s.size}`;
    if (v === this.seenOnDisk) return;
    if (s.size > MAX_FILE) throw new Error('the file is too large');
    this.use(await readFile(path));
    this.seenOnDisk = v;
  }

  private async fetched(db: Db, from: string, now: Date): Promise<void> {
    // Another address than before: what came from the old one stays until the new one has answered. Its date says nothing about
    // the lists of another maker, so it is forgotten.
    await db.query(
      `INSERT INTO country_file (source) VALUES ($1) ON CONFLICT (only_one) DO UPDATE SET source = $1, checked_at = 'epoch', built_at = NULL WHERE country_file.source <> $1`,
      [from],
    );
    // Taken by moving the time: one replica fetches.
    const mine = await db.query(
      `UPDATE country_file SET checked_at = $2 WHERE checked_at < $2::timestamptz - make_interval(hours => $1) RETURNING source`,
      [CHECK_HOURS, now],
    );
    if (mine.length) {
      try {
        const got = await download(from, now);
        const o = Countries.open(got);
        const packed = isGzip(got) ? got : gzipSync(got);
        // Not an older one: an address that goes back in time would undo what is known.
        await db.query(
          `UPDATE country_file SET content = $1, sha256 = $2, built_at = $3, error = NULL WHERE built_at IS NULL OR built_at <= $3`,
          [packed, sha(packed), o.builtAt],
        );
        await db.query(`UPDATE country_file SET error = NULL`);
      } catch (e) {
        const x = e as Error & { cause?: Error };
        const why = (x.cause?.message || x.message).slice(0, 300);
        // Tried again in an hour, not in twelve.
        await db.query(
          `UPDATE country_file SET error = $1, checked_at = $2::timestamptz - make_interval(hours => $3)`,
          [why, now, CHECK_HOURS - 1],
        );
        console.error('country file not fetched', why);
      }
    }
    const have = await db.one<{ sha256: string | null }>(`SELECT sha256 FROM country_file`);
    if (have?.sha256 && have.sha256 !== this.loaded)
      this.use(Buffer.from((await db.one<{ content: Uint8Array }>(`SELECT content FROM country_file`))!.content));
  }
}

const codeOf = (r: Entry | null): string | undefined => {
  const c = typeof r?.country === 'object' ? r.country.iso_code : (r?.country_code ?? r?.country);
  return typeof c === 'string' && /^[A-Z]{2}$/.test(c) && c !== 'ZZ' ? c : undefined;
};

/** `{YYYY-MM}` in the address: this month's file, or last month's while this one isn't there yet. */
async function download(address: string, now: Date): Promise<Buffer> {
  const month = (back: number) =>
    new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1)).toISOString().slice(0, 7);
  const urls = address.includes('{YYYY-MM}') ? [0, 1].map((n) => address.replaceAll('{YYYY-MM}', month(n))) : [address];
  let status = 0;
  for (const url of urls) {
    // nosemgrep: dnb-server-request -- DNB_GEO_DB, set by the operator who runs the server
    const res = await fetch(url, { headers: { 'user-agent': 'dnb' }, signal: AbortSignal.timeout(120_000) });
    status = res.status;
    if (!res.ok || !res.body) {
      await res.body?.cancel().catch(() => undefined);
      continue;
    }
    const chunks: Uint8Array[] = [];
    let n = 0;
    for await (const c of res.body as unknown as AsyncIterable<Uint8Array>) {
      n += c.length;
      if (n > MAX_FILE) throw new Error('the file is too large');
      chunks.push(c);
    }
    return Buffer.concat(chunks);
  }
  throw new Error(`the server answered HTTP ${status}`);
}

/** For the console and the diagnostics. */
export async function countryStatus(
  d: { db: Db; config: Pick<Config, 'geoDb' | 'geoHeader'>; countries: Countries },
  now = new Date(),
): Promise<{
  source: 'proxy' | 'file' | null;
  name: string | null;
  builtAt: string | null;
  old: boolean;
  error: string | null;
}> {
  if (d.config.geoHeader) return { source: 'proxy', name: null, builtAt: null, old: false, error: null };
  if (!d.config.geoDb) return { source: null, name: null, builtAt: null, old: false, error: null };
  const row = /^https?:/.test(d.config.geoDb)
    ? await systemDb(d.db).one<{ error: string | null }>(`SELECT error FROM country_file`)
    : undefined;
  const about = d.countries.about;
  return {
    source: 'file',
    name: about?.name ?? null,
    builtAt: about?.builtAt.toISOString() ?? null,
    old: !!about && now.getTime() - about.builtAt.getTime() > OLD_DAYS * 86_400_000,
    error: row?.error ?? (about ? null : 'The file has not been read yet.'),
  };
}
