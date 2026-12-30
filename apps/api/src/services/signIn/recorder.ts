import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { promisify } from 'node:util';
import { gunzip, gzip } from 'node:zlib';
import type { Db } from '../../db/index.ts';
import { newId } from '../../lib/crypto.ts';
import type { Keyring } from '../keys.ts';
import type { SignInKind } from './settings.ts';

/**
 * What happened in one connection, as lines of JSON: compressed, encrypted with a key of its own, and written while the
 * session runs (every 2 seconds, or 64 KiB). A recording that can't be written ends the session: what must be recorded
 * must not go on unrecorded. The number of chunks and a hash over all of them go to the audit log, which shows changes.
 */
export type RecordedEvent = { t: number; k: string } & Record<string, unknown>;

export const FLUSH_MS = 2000;
export const FLUSH_BYTES = 64 * 1024;
/** Alive, also when nothing is typed: a recording without a sign of life was interrupted (the sweep closes it). */
export const TOUCH_MS = 60_000;
/** Not yet written: a database that is slower than the session ends it, instead of filling the memory. */
export const MAX_PENDING = 32 * 1024 * 1024;
/** One recording, before compression. */
export const MAX_RECORDING = 512 * 1024 * 1024;

export interface RecordingStart {
  tenantId: string;
  applicationId: string;
  accessSessionId?: string;
  kind: SignInKind;
  actor: { type: 'user' | 'agent'; id: string; label: string };
  actsFor?: string;
  /** Starts only when somebody else watches. */
  watch?: boolean;
}

const seal = (key: Buffer, plain: Buffer, aad: string) => {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]);
};
const open = (key: Buffer, sealed: Buffer, aad: string) => {
  const d = createDecipheriv('aes-256-gcm', key, sealed.subarray(0, 12), { authTagLength: 16 });
  d.setAAD(Buffer.from(aad));
  d.setAuthTag(sealed.subarray(12, 28));
  return Buffer.concat([d.update(sealed.subarray(28)), d.final()]);
};
const zip = promisify(gzip);
const unzip = promisify(gunzip);
const aadOf = (id: string, seq: number) => `${id}|${seq}`;

export class Recorder {
  readonly id: string;
  private readonly db: Db;
  private readonly tenantId: string;
  private readonly key: Buffer;
  private readonly started = Date.now();
  private readonly hash = createHash('sha256');
  private lines: string[] = [];
  private pending = 0;
  private seq = 0;
  private events = 0;
  private bytes = 0;
  private incomplete = false;
  private ended = false;
  private broken = false;
  private readonly timer: NodeJS.Timeout;
  private touched = Date.now();
  private writing: Promise<void> = Promise.resolve();
  /** Called once when the recording can't go on: the session must end. */
  onFailure?: (why: string) => void;

  private constructor(db: Db, tenantId: string, id: string, key: Buffer) {
    this.db = db;
    this.tenantId = tenantId;
    this.id = id;
    this.key = key;
    this.timer = setInterval(() => {
      void this.flush();
    }, FLUSH_MS);
    this.timer.unref();
  }

  static async start(db: Db, keys: Keyring, s: RecordingStart): Promise<Recorder> {
    const id = newId('rec');
    const key = randomBytes(32);
    await db.query(
      `INSERT INTO session_recordings (id, tenant_id, application_id, access_session_id, actor_type, actor_id, actor_label, kind, key_enc, watch_needed, acts_for) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [
        id,
        s.tenantId,
        s.applicationId,
        s.accessSessionId ?? null,
        s.actor.type,
        s.actor.id,
        s.actor.label,
        s.kind,
        await keys.encrypt(s.tenantId, 'recording.key', key.toString('base64url')),
        !!s.watch,
        s.actsFor ?? null,
      ],
    );
    return new Recorder(db, s.tenantId, id, key);
  }

  async setLogin(login: string) {
    await this.db.query(`UPDATE session_recordings SET login = $2 WHERE id = $1`, [this.id, login.slice(0, 200)]);
  }

  /** False: not kept, because the recording has ended. What has to be recorded must not happen then. */
  add(k: string, data: Record<string, unknown> = {}): boolean {
    if (this.ended || this.broken) return false;
    const line = JSON.stringify({ t: Date.now() - this.started, k, ...data });
    this.lines.push(line);
    this.pending += line.length;
    this.events++;
    this.bytes += line.length;
    if (this.pending > MAX_PENDING) this.fail('the recording could not be written fast enough');
    else if (this.bytes > MAX_RECORDING) this.fail('the recording reached its largest size; connect again to go on');
    else if (this.pending >= FLUSH_BYTES) void this.flush();
    return true;
  }
  /** Something was left out (the middle of a large file copy). */
  partial() {
    this.incomplete = true;
  }

  private fail(why: string) {
    if (this.broken) return;
    this.broken = true;
    this.incomplete = true;
    this.onFailure?.(why);
  }

  /** One write at a time, in order. */
  private flush(): Promise<void> {
    this.writing = this.writing
      .then(async () => {
        if (!this.lines.length) {
          if (Date.now() - this.touched < TOUCH_MS || this.ended) return;
          this.touched = Date.now();
          await this.db.query(`UPDATE session_recordings SET last_at = now() WHERE id = $1`, [this.id]);
          return;
        }
        const lines = this.lines;
        const size = this.pending;
        const seq = this.seq;
        this.lines = [];
        const data = seal(this.key, await zip(Buffer.from(lines.join('\n'))), aadOf(this.id, seq));
        await this.db.tx(async (t) => {
          await t.query(
            `INSERT INTO session_recording_chunks (recording_id, seq, tenant_id, data) VALUES ($1,$2,$3,$4)`,
            [this.id, seq, this.tenantId, data],
          );
          await t.query(
            `UPDATE session_recordings SET last_at = now(), chunks = $2, events = events + $3, bytes = bytes + $4 WHERE id = $1`,
            [this.id, seq + 1, lines.length, data.length],
          );
        });
        this.pending -= size;
        this.seq = seq + 1;
        this.hash.update(data);
        this.touched = Date.now();
      })
      .catch(() => {
        this.fail('the recording could not be written');
      });
    return this.writing;
  }

  /** Writes the rest and closes the recording; what the audit log should say about it. */
  async finish(
    reason: string,
  ): Promise<{ recordingId: string; chunks: number; events: number; sha256: string; incomplete: boolean }> {
    clearInterval(this.timer);
    await this.flush();
    this.ended = true;
    const sum = {
      recordingId: this.id,
      chunks: this.seq,
      events: this.events,
      sha256: this.hash.digest('hex'),
      incomplete: this.incomplete,
    };
    await this.db.query(
      `UPDATE session_recordings SET ended_at = now(), last_at = now(), end_reason = $2, incomplete = $3 WHERE id = $1`,
      [this.id, reason.slice(0, 300), this.incomplete],
    );
    return sum;
  }
}

/** The events of up to `limit` chunks from `from` on, decrypted. A missing or changed chunk is an error. */
export async function readRecording(
  db: Db,
  keys: Keyring,
  r: { id: string; tenant_id: string; key_enc: string; chunks: number },
  from: number,
  limit: number,
): Promise<{ events: RecordedEvent[]; next: number | null }> {
  const key = Buffer.from(await keys.decrypt(r.tenant_id, 'recording.key', r.key_enc), 'base64url');
  const rows = await db.query<{ seq: number; data: Uint8Array }>(
    `SELECT seq, data FROM session_recording_chunks WHERE recording_id = $1 AND seq >= $2 AND seq < $3 ORDER BY seq LIMIT $4`,
    [r.id, from, r.chunks, limit],
  );
  if (rows.length !== Math.max(0, Math.min(limit, r.chunks - from)))
    throw new Error('part of the recording is missing');
  const events: RecordedEvent[] = [];
  for (const row of rows) {
    const text = (await unzip(open(key, Buffer.from(row.data), aadOf(r.id, row.seq)))).toString('utf8');
    for (const line of text.split('\n')) events.push(JSON.parse(line) as RecordedEvent);
  }
  const next = from + rows.length;
  return { events, next: next < r.chunks ? next : null };
}

/** The API stopped in the middle: say so, instead of showing a session that never ends. */
export const INTERRUPTED_MINUTES = 5;
export const markInterrupted = (db: Pick<Db, 'query'>) =>
  db.query(
    `UPDATE session_recordings SET ended_at = last_at, end_reason = 'interrupted', incomplete = true WHERE ended_at IS NULL AND last_at < now() - make_interval(mins => $1)`,
    [INTERRUPTED_MINUTES],
  );
export async function sweepRecordings(db: Db, keepDays: number): Promise<void> {
  await markInterrupted(db);
  if (keepDays > 0)
    await db.query(`DELETE FROM session_recordings WHERE ended_at < now() - make_interval(days => $1)`, [keepDays]);
}
