import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Socket } from 'node:net';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';

/**
 * Every request people make to apps (Settings → What is logged; off by default): who, app, method, path, status, bytes, duration.
 * Never the part after "?", a body or a header: those can hold passwords, tokens and what somebody searched for.
 *
 * Lines are kept in memory and written together every second, so that a page with 200 pictures costs one statement. If the database
 * can't keep up or is down, new lines are dropped rather than the app made slower, and the audit log says how many.
 */
export interface RequestLine {
  tenant_id: string;
  at: string;
  user_id: string;
  email: string;
  app_id: string;
  app_name: string;
  session_id: string;
  device_id: string | null;
  source_ip: string | null;
  method: string;
  path: string;
  status: number;
  bytes: number;
  ms: number;
  request_id: string;
}
export const MAX_WAITING = 20_000;
const BATCH = 1000;
export const DEFAULT_DAYS = 30;
/** Lines appear a moment after they get their number: a destination that is up to date must not step over one that is still on its way. */
export const SETTLED = `written_at < now() - interval '5 seconds'`;

export class RequestLog {
  private waiting: RequestLine[] = [];
  private lost = new Map<string, number>();
  private writing?: Promise<void>;
  private readonly d: Pick<AppDeps, 'db' | 'audit'>;
  constructor(d: Pick<AppDeps, 'db' | 'audit'>) {
    this.d = d;
  }

  add(line: RequestLine) {
    if (this.waiting.length >= MAX_WAITING) {
      this.lost.set(line.tenant_id, (this.lost.get(line.tenant_id) ?? 0) + 1);
      return;
    }
    this.waiting.push(line);
  }
  /** Writes what is waiting. One at a time: a slow database gets one statement, not one more every second. */
  flush(): Promise<void> {
    return (this.writing ??= this.write().finally(() => {
      this.writing = undefined;
    }));
  }
  private async write() {
    await asSystem(async () => {
      while (this.waiting.length) {
        const batch = this.waiting.slice(0, BATCH);
        try {
          await insert(this.d.db, batch);
        } catch (e) {
          // The database is away: they stay, and the next round tries again. It answers, but refuses one line: only that one is missing.
          await this.d.db.query('SELECT 1').catch(() => {
            throw e;
          });
          // Each line leaves as soon as it is stored or counted: if the database goes away in the middle, none comes twice.
          for (const line of batch) {
            await insert(this.d.db, [line]).catch(async () => {
              await this.d.db.query('SELECT 1');
              this.lost.set(line.tenant_id, (this.lost.get(line.tenant_id) ?? 0) + 1);
            });
            this.waiting.shift();
          }
          continue;
        }
        this.waiting.splice(0, batch.length);
      }
      for (const [tenantId, n] of [...this.lost]) {
        this.lost.delete(tenantId);
        await this.d.audit.record({
          tenantId,
          actor: { type: 'system', label: 'request log' },
          action: 'request_log.incomplete',
          result: 'failure',
          reason: `${n} requests are missing from the request log: they came faster than the database could store them.`,
          details: { missing: n },
        });
      }
    });
  }

  /** One line for this request, once its answer is through (or given up). */
  follow(
    req: FastifyRequest,
    reply: FastifyReply,
    about: Pick<RequestLine, 'tenant_id' | 'user_id' | 'email' | 'app_id' | 'app_name' | 'session_id' | 'device_id'> & {
      target: string;
      socket: boolean;
    },
  ) {
    const { target, socket, ...who } = about;
    const start = Date.now();
    const wire: Socket = req.raw.socket;
    const before = wire.bytesWritten ?? 0;
    let done = false;
    const end = () => {
      if (done) return;
      done = true;
      // An open WebSocket has no answer of ours: 101. Nothing sent at all: the visitor was gone first (499, as nginx says it).
      const status =
        socket && reply.sent && !reply.raw.headersSent ? 101 : reply.raw.headersSent ? reply.raw.statusCode : 499;
      this.add({
        ...who,
        at: new Date(start).toISOString(),
        source_ip: req.clientIp || null,
        method: req.method.slice(0, 20),
        path: target.split('?', 1)[0]!.slice(0, 500),
        status,
        bytes: Math.max(0, (wire.bytesWritten ?? 0) - before),
        ms: Date.now() - start,
        request_id: req.id,
      });
    };
    if (socket) wire.once('close', end);
    reply.raw.once('close', end);
  }
}

const COLUMNS = {
  tenant_id: 'text',
  at: 'timestamptz',
  user_id: 'text',
  email: 'text',
  app_id: 'text',
  app_name: 'text',
  session_id: 'text',
  device_id: 'text',
  source_ip: 'text',
  method: 'text',
  path: 'text',
  status: 'integer',
  bytes: 'bigint',
  ms: 'integer',
  request_id: 'text',
} satisfies Record<keyof RequestLine, string>;
const NAMES = Object.keys(COLUMNS).join(', ');
const insert = (db: Pick<Db, 'query'>, lines: RequestLine[]) =>
  db.query(
    `INSERT INTO request_log (${NAMES}) SELECT ${NAMES} FROM jsonb_to_recordset($1::jsonb) AS x(${Object.entries(
      COLUMNS,
    )
      .map(([k, t]) => `${k} ${t}`)
      .join(', ')})`,
    [JSON.stringify(lines)],
  );

/** Lines older than each organization keeps them; in pieces, so that no single statement holds the table for long. */
export async function requestLogSweep(db: Pick<Db, 'query'>, piece = 20_000): Promise<number> {
  let n = 0;
  for (const t of await db.query<{ id: string; days: number }>(
    `SELECT id, COALESCE((settings->>'requestLogDays')::int, ${DEFAULT_DAYS}) AS days FROM tenants`,
  )) {
    for (let gone = piece; gone === piece; n += gone)
      gone = (
        await db.query(
          `DELETE FROM request_log WHERE seq IN (SELECT seq FROM request_log WHERE tenant_id = $1 AND at < now() - make_interval(days => $2) LIMIT ${piece}) RETURNING 1`,
          [t.id, t.days],
        )
      ).length;
  }
  return n;
}
