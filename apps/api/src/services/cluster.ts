import { every } from '../lib/every.ts';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import WebSocket from 'ws';
import { EventEmitter } from 'node:events';
import { systemDb, type Db } from '../db/index.ts';
import { safeEqual } from '../lib/crypto.ts';
import type { TunnelJob, TunnelResult } from './tunnel.ts';
import { keepAlive, whenTaken } from '@dnb/shared/keepalive';
import { waitForSocket, type OpenStream, OPEN_TIMEOUT_MS } from './streams.ts';

/**
 * Multi-replica control plane without extra infrastructure (Postgres + replica-to-replica calls).
 *
 *  - Each replica registers its internal URL (`DNB_INTERNAL_URL`, typically http://<pod-ip>:8080) in
 *    `replicas` and heartbeats every 5 s; replicas silent for 15 s are considered dead.
 *  - Connectors attach to *some* replica. The replica records that in `connector_presence`
 *    (long-poll channel refreshed on every poll, stream channel on attach and every 20 s).
 *  - When a request needs a connector that is attached elsewhere, the replica forwards it:
 *      web requests  → POST /internal/v1/dispatch on the owning replica
 *      TCP streams   → WebSocket /internal/v1/stream on the owning replica (bytes relayed)
 *      a connector's answer that reaches another replica → POST /internal/v1/respond on the one that waits for it
 *    Internal calls are authenticated with an HMAC (key derived from DNB_ENCRYPTION_KEY) over a
 *    timestamp, method, path and body hash, with a 60 s window. They are never exposed publicly.
 *  - `lease()` gives cluster-wide single-run semantics for periodic jobs.
 */

const REPLICA_TTL_S = 15;
const PRESENCE_TTL_S = 60;
export const INTERNAL_WINDOW_S = 60;

/** Replica-to-replica HMAC key: derived from the system data key (Keyring.systemSecret), shared via the DB. */
export const INTERNAL_KEY_LABEL = 'dnb-internal-v1';
export function internalKey(secret: Buffer): Buffer {
  return createHmac('sha256', secret).update(INTERNAL_KEY_LABEL).digest();
}

/** Every call carries a fresh random nonce (signed), so identical requests in the same second (parallel
 *  stream forwards to one app) stay distinct and the receiver can refuse true replays by nonce. */
/** `to`: the replica it is meant for (its internal address), so that a captured call can't be sent on to another one. */
const origin = (url: string) => (url ? new URL(url).origin : '');
export function signInternal(
  key: Buffer,
  method: string,
  pathWithQuery: string,
  body = '',
  ts = Math.floor(Date.now() / 1000),
  nonce = randomBytes(12).toString('hex'),
  to = '',
) {
  const bodyHash = createHash('sha256').update(body).digest('hex');
  return {
    'x-dnb-internal-ts': String(ts),
    'x-dnb-internal-nonce': nonce,
    'x-dnb-internal-sig': createHmac('sha256', key)
      .update(`${ts}.${nonce}.${method.toUpperCase()}.${pathWithQuery}.${bodyHash}.${origin(to)}`)
      .digest('hex'),
  };
}

export function verifyInternal(
  key: Buffer,
  method: string,
  pathWithQuery: string,
  body: string,
  headers: Record<string, unknown>,
  self = '',
): boolean {
  const ts = String(headers['x-dnb-internal-ts'] ?? '');
  const sig = String(headers['x-dnb-internal-sig'] ?? '');
  const nonce = String(headers['x-dnb-internal-nonce'] ?? '');
  if (
    !/^\d{9,11}$/.test(ts) ||
    Math.abs(Date.now() / 1000 - Number(ts)) > INTERNAL_WINDOW_S ||
    !/^[0-9a-f]{24}$/.test(nonce)
  )
    return false;
  return safeEqual(sig, signInternal(key, method, pathWithQuery, body, Number(ts), nonce, self)['x-dnb-internal-sig']);
}

/** Is the lease still ours? */
export type Held = () => boolean;
export const ALWAYS: Held = () => true;

export class Cluster {
  readonly replicaId = `rep_${randomBytes(8).toString('hex')}`;
  private timers: NodeJS.Timeout[] = [];
  readonly key: Buffer;

  private db: Db;
  internalUrl: string | undefined;
  constructor(db: Db, encryptionKey: Buffer, internalUrl: string | undefined) {
    this.db = systemDb(db); /* replicas, presence, leases: installation-wide */
    this.internalUrl = internalUrl;
    this.key = internalKey(encryptionKey);
  }

  get enabled() {
    return !!this.internalUrl;
  }

  async beat(): Promise<void> {
    if (!this.internalUrl) return;
    await this.db.query(
      `INSERT INTO replicas (id, internal_url) VALUES ($1,$2) ON CONFLICT (id) DO UPDATE SET internal_url = $2, last_seen_at = now()`,
      [this.replicaId, this.internalUrl],
    );
  }

  start(refreshStreams: () => { connectorId: string; groupId: string }[]): void {
    if (!this.internalUrl) return;
    void this.beat().catch(() => undefined);
    this.timers.push(setInterval(() => void this.beat().catch(() => undefined), 5_000));
    this.timers.push(every(20_000, () => this.refresh(refreshStreams()), 'connector presence not renewed'));
    this.timers.push(
      setInterval(
        () =>
          void this.db
            .query(`DELETE FROM replicas WHERE last_seen_at < now() - interval '1 hour'`)
            .catch(() => undefined),
        600_000,
      ),
    );
  }

  async stop(): Promise<void> {
    this.timers.forEach(clearInterval);
    this.timers = [];
    if (!this.internalUrl) return;
    await this.db
      .query(`DELETE FROM connector_presence WHERE replica_id = $1`, [this.replicaId])
      .catch(() => undefined);
    await this.db.query(`DELETE FROM replicas WHERE id = $1`, [this.replicaId]).catch(() => undefined);
  }

  async announce(connectorId: string, groupId: string, channel: 'poll' | 'stream', refresh = false): Promise<void> {
    if (!this.internalUrl) return;
    // A refresh only renews our own entry: a channel that is dead, but not noticed yet, must not take the place of the replica the
    // connector has moved to.
    await this.db.query(
      `INSERT INTO connector_presence (connector_id, channel, group_id, replica_id) VALUES ($1,$2,$3,$4)
                         ON CONFLICT (connector_id, channel) DO UPDATE SET group_id = $3, replica_id = $4, updated_at = now()
                           WHERE NOT $5::boolean OR connector_presence.replica_id = $4 OR connector_presence.updated_at < now() - make_interval(secs => $6)`,
      [connectorId, channel, groupId, this.replicaId, refresh, PRESENCE_TTL_S],
    );
  }

  /** All open streams of this replica at once, with the same rule as one `announce(…, refresh)`: only entries that are ours, or dead. */
  async refresh(streams: { connectorId: string; groupId: string }[]): Promise<void> {
    if (!this.internalUrl) return;
    const all = [...new Map(streams.map((s) => [s.connectorId, s.groupId]))];
    for (let i = 0; i < all.length; i += 1000) {
      const part = all.slice(i, i + 1000);
      // In order: two replicas that renew the same connectors must not wait for each other.
      await this.db.query(
        `INSERT INTO connector_presence (connector_id, channel, group_id, replica_id)
         SELECT x.id, 'stream', x.g, $3 FROM unnest($1::text[], $2::text[]) AS x(id, g) ORDER BY x.id
         ON CONFLICT (connector_id, channel) DO UPDATE SET group_id = EXCLUDED.group_id, replica_id = $3, updated_at = now()
           WHERE connector_presence.replica_id = $3 OR connector_presence.updated_at < now() - make_interval(secs => $4)`,
        [part.map(([id]) => id), part.map(([, g]) => g), this.replicaId, PRESENCE_TTL_S],
      );
    }
  }

  async withdraw(connectorId: string, channel: 'poll' | 'stream'): Promise<void> {
    if (!this.internalUrl) return;
    await this.db.query(`DELETE FROM connector_presence WHERE connector_id = $1 AND channel = $2 AND replica_id = $3`, [
      connectorId,
      channel,
      this.replicaId,
    ]);
  }

  /** Other live replicas that currently hold a connector of `groupId` on `channel`. */
  // Cached ~2 s per group for the per-request "is any replica streaming this group?" check on the
  // proxy hot path. owners() itself stays exact (forwarding decisions, presence expiry).
  private ownerCache = new Map<string, { at: number; v: Promise<{ replicaId: string; url: string }[]> }>();
  async ownersCached(groupId: string, channel: 'poll' | 'stream'): Promise<{ replicaId: string; url: string }[]> {
    if (!this.internalUrl) return [];
    const key = `${channel}:${groupId}`;
    const hit = this.ownerCache.get(key);
    if (hit && Date.now() - hit.at < 2000) return hit.v;
    if (this.ownerCache.size > 5000) this.ownerCache.clear();
    const v = this.owners(groupId, channel).catch((e) => {
      this.ownerCache.delete(key);
      throw e;
    });
    this.ownerCache.set(key, { at: Date.now(), v });
    return v;
  }
  async owners(groupId: string, channel: 'poll' | 'stream'): Promise<{ replicaId: string; url: string }[]> {
    if (!this.internalUrl) return [];
    return (
      await this.db.query<{ replica_id: string; internal_url: string }>(
        `SELECT DISTINCT p.replica_id, r.internal_url FROM connector_presence p JOIN replicas r ON r.id = p.replica_id
        WHERE p.group_id = $1 AND p.channel = $2 AND p.replica_id <> $3
          AND p.updated_at > now() - make_interval(secs => $4) AND r.last_seen_at > now() - make_interval(secs => $5)
        ORDER BY p.replica_id`,
        [groupId, channel, this.replicaId, PRESENCE_TTL_S, REPLICA_TTL_S],
      )
    ).map((r) => ({ replicaId: r.replica_id, url: r.internal_url }));
  }

  /** Cluster-wide lease: true if this replica holds `name` until now + seconds. */
  async lease(name: string, seconds: number): Promise<boolean> {
    const r = await this.db.query(
      `INSERT INTO job_leases (name, owner, until) VALUES ($1, $2, now() + make_interval(secs => $3))
      ON CONFLICT (name) DO UPDATE SET owner = $2, until = now() + make_interval(secs => $3) WHERE job_leases.until < now() OR job_leases.owner = $2 RETURNING owner`,
      [name, this.replicaId, seconds],
    );
    return r.length > 0;
  }

  /**
   * Does the work if this replica gets the lease, and keeps the lease as long as the work takes. Afterwards it runs out by itself, so the
   * others leave this turn out.
   *
   * `held` says whether the lease is still ours, by our own clock: it says no before another replica can get it, also while the database
   * can't be reached. Work that goes through a list asks before each item and stops: what is left is the next replica's. The one item it
   * is at can still be finished, so this is "at least once", not "exactly once": every item has to be safe to do twice at the same time.
   * Each claims its row in the statement that changes it, or writes the same again (tests/api/twice.test.ts does all of them twice).
   */
  async whileLeased<T>(name: string, seconds: number, work: (held: Held) => Promise<T>): Promise<T | undefined> {
    const ms = seconds * 1000;
    // From before the question: the database counts from when it answers, so we are always the first to think that it is over.
    const asked = performance.now();
    if (!(await this.lease(name, seconds))) return undefined;
    let until = asked + ms;
    let lost = false;
    const held = () => !lost && performance.now() < until;
    const renew = setInterval(() => {
      if (!held()) return; // over: another replica may have it, and must not lose it to us
      const from = performance.now();
      this.lease(name, seconds).then(
        (mine) => {
          if (mine) until = Math.max(until, from + ms);
          else lost = true;
        },
        () => undefined, // tried again soon
      );
    }, ms / 3);
    try {
      return await work(held);
    } finally {
      clearInterval(renew);
      if (!held())
        console.error(
          `${name}: the lease ran out during the work (database away?); what was left is for the next turn`,
        );
    }
  }

  // ---- Forwarding ---------------------------------------------------------------------------------
  async forwardDispatch(
    url: string,
    groupId: string,
    job: Omit<TunnelJob, 'id'>,
    timeoutMs: number,
  ): Promise<TunnelResult | null> {
    const path = '/internal/v1/dispatch';
    const body = JSON.stringify({ groupId, job, timeoutMs });
    // nosemgrep: dnb-server-request -- another replica, by the address it wrote into our own database; the call is signed
    const res = await fetch(url.replace(/\/$/, '') + path, {
      method: 'POST',
      body,
      headers: {
        'content-type': 'application/json',
        ...signInternal(this.key, 'POST', path, body, undefined, undefined, url),
      },
      signal: AbortSignal.timeout(timeoutMs + 2_000),
    });
    if (res.status === 409) return null; // its connector went to another replica meanwhile
    if (res.status === 504) throw Object.assign(new Error('connector did not respond in time'), { timeout: true });
    if (!res.ok) throw new Error(`replica forward failed (HTTP ${res.status})`);
    return (await res.json()) as TunnelResult;
  }

  /** A connector's answer to a job another replica handed out (the load balancer sent it here): pass it on. */
  /** The other replica that gave out this job, by its id. */
  private ownerOf(jobId: string): string | undefined {
    const owner = /^(rep_[0-9a-f]{16})\./.exec(jobId)?.[1];
    return this.internalUrl && owner !== this.replicaId ? owner : undefined;
  }
  /** Could it be a job of another replica? Whether it really is, only that one knows. */
  elsewhere(jobId: string): boolean {
    return this.ownerOf(jobId) !== undefined;
  }
  async forwardRespond(connectorId: string, jobId: string, result: TunnelResult): Promise<boolean> {
    const owner = this.ownerOf(jobId);
    if (!owner) return false;
    const r = await this.db.one<{ internal_url: string }>(
      `SELECT internal_url FROM replicas WHERE id = $1 AND last_seen_at > now() - make_interval(secs => $2)`,
      [owner, REPLICA_TTL_S],
    );
    if (!r) return false;
    const path = '/internal/v1/respond';
    const body = JSON.stringify({ connectorId, jobId, result });
    // nosemgrep: dnb-server-request -- another replica, as above
    const res = await fetch(r.internal_url.replace(/\/$/, '') + path, {
      method: 'POST',
      body,
      headers: {
        'content-type': 'application/json',
        ...signInternal(this.key, 'POST', path, body, undefined, undefined, r.internal_url),
      },
      signal: AbortSignal.timeout(10_000),
    });
    return res.ok;
  }

  forwardStream(url: string, groupId: string, appId: string, host: string, port: number): Promise<OpenStream> {
    const q = new URLSearchParams({ group: groupId, app: appId, host, port: String(port) }).toString();
    const path = `/internal/v1/stream?${q}`;
    const ws = new WebSocket(url.replace(/^http/, 'ws').replace(/\/$/, '') + path, {
      headers: signInternal(this.key, 'GET', path, '', undefined, undefined, url),
      handshakeTimeout: 5000,
      maxPayload: 1024 * 1024,
      perMessageDeflate: false,
    });
    return new Promise((resolve, reject) => {
      const late = setTimeout(() => {
        reject(new Error('the other replica did not open the stream in time'));
        ws.terminate();
      }, OPEN_TIMEOUT_MS + 2000);
      ws.once('message', () => clearTimeout(late));
      ws.once('close', () => clearTimeout(late));
      keepAlive(ws); // a lost machine closes nothing: without this a quiet session would hang
      const stream = new RelayStream(ws);
      const fail = (e: Error) => reject(e);
      ws.once('error', fail);
      ws.on('error', () => undefined); // a late error (after we settled) must never be an uncaught one
      // With this listener attached, ws leaves closing the refused request to us.
      ws.once('unexpected-response', (req, res) => {
        req.destroy();
        reject(new Error(`replica refused the stream (HTTP ${res.statusCode})`));
      });
      // The owning replica sends a single text frame "opened" once the connector stream is ready.
      ws.once('message', (d, isBinary) => {
        if (!isBinary && String(d) === 'opened') {
          ws.off('error', fail);
          stream.wire();
          resolve(stream);
        } else {
          ws.close();
          reject(new Error(String(d) || 'stream refused'));
        }
      });
      ws.once('close', (code, reason) =>
        reject(
          Object.assign(new Error(reason.toString() || 'replica closed the stream'), { byConnector: code === 4503 }),
        ),
      );
    });
  }
}

/** A TunnelStream whose bytes travel over an internal WebSocket to the replica owning the connector. */
class RelayStream extends EventEmitter implements OpenStream {
  readonly sid = 0;
  readonly connectorId = 'remote';
  bytesIn = 0;
  bytesOut = 0;
  private early: Buffer[] = [];
  private closed = false;
  private closeReason?: string;
  private lost = false;
  private ws: WebSocket;
  constructor(ws: WebSocket) {
    super();
    this.ws = ws;
    this.on('newListener', (ev: string) => {
      if (ev === 'data' && this.early.length)
        queueMicrotask(() => {
          const q = this.early;
          this.early = [];
          for (const b of q) this.emit('data', b);
        });
      if (ev === 'close' && this.closed) queueMicrotask(() => this.emit('close', this.closeReason, this.lost));
    });
  }
  wire() {
    this.ws.on('message', (d, isBinary) => {
      if (!isBinary || this.closed) return;
      const b = d as Buffer;
      this.bytesIn += b.length;
      if (this.listenerCount('data')) this.emit('data', b);
      else this.early.push(b);
    });
    this.ws.on('close', (code, reason) => this.finish(reason.toString() || 'relay closed', code !== 1000));
    this.ws.on('error', () => this.finish('relay error', true));
  }
  write(data: Buffer) {
    if (this.closed) return false;
    this.bytesOut += data.length;
    this.ws.send(data);
    if (this.ws.bufferedAmount < 4 * 1024 * 1024) return true;
    waitForSocket(this.ws, this);
    return false;
  }
  /** Backpressure across replicas: stop reading the relay socket (TCP flow control does the rest). */
  pause() {
    this.ws.pause();
  }
  resume() {
    this.ws.resume();
  }
  end(lost = false) {
    if (this.closed) return;
    this.finish('closed by broker');
    this.ws.resume();
    if (lost) this.ws.close(4504);
    else
      whenTaken(this.ws, (taken) => {
        if (this.ws.readyState === this.ws.OPEN) this.ws.close(taken ? 1000 : 4504);
      });
  }
  private over: (() => void)[] = [];
  whenOver(f: () => void) {
    if (this.closed) f();
    else this.over.push(f);
  }
  private finish(reason: string, lost = false) {
    if (this.closed) return;
    this.closed = true;
    for (const f of this.over.splice(0)) f();
    this.closeReason = reason;
    this.lost = lost;
    if (this.listenerCount('close')) this.emit('close', reason, lost);
  }
}
