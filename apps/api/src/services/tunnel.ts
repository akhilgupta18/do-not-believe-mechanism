import { randomUUID } from 'node:crypto';

/**
 * Outbound-only tunnel broker (control-plane side).
 *
 * Connectors never accept inbound connections. They long-poll the broker for work over HTTPS
 * (GET /connector/v1/poll) and post results back (POST /connector/v1/respond/:id). The broker
 * queues jobs per connector group and hands each job to exactly one connector.
 *
 * This is the "tunnel abstraction": `dispatch()` is the only interface the access broker uses.
 * It is the way without a stream channel: jobs that the connector fetches by asking. Usually the bytes go over the connector's
 * WebSocket (services/streams.ts, docs/connector-model.md). With several replicas, the one that has the connector does the
 * work, and the others ask it (services/cluster.ts).
 */

export interface TunnelTarget {
  host: string;
  port: number;
  protocol: string;
}
export type TunnelJob =
  | {
      id: string;
      kind: 'http';
      appId: string;
      target: TunnelTarget;
      method: string;
      path: string;
      headers: Record<string, string>;
      bodyB64?: string;
    }
  | { id: string; kind: 'probe'; appId: string; target: TunnelTarget };

export interface TunnelResult {
  ok: boolean;
  status?: number;
  headers?: Record<string, string>;
  setCookies?: string[];
  bodyB64?: string;
  latencyMs?: number;
  error?: string;
}

type DistributiveOmit<T, K extends keyof any> = T extends unknown ? Omit<T, K> : never;

interface Pending {
  resolve: (r: TunnelResult) => void;
  reject: (e: Error) => void;
  timer: NodeJS.Timeout;
  connectorId?: string;
  groupId: string;
}
interface Waiter {
  connectorId: string;
  groupId: string;
  resolve: (jobs: TunnelJob[]) => void;
  timer: NodeJS.Timeout;
}

export class TunnelTimeoutError extends Error {}
/** This replica has no connector of the group waiting (any more): the asking one looks again. */
export class NotWaitingError extends Error {}
const PICKUP_MS = 300;
const POLL_BYTES = 2 * 1024 * 1024;
const sizeOf = (j: TunnelJob) => ('bodyB64' in j ? (j.bodyB64?.length ?? 0) : 0) + 64 * 1024; // its headers, generously
/** A connector that is there asks for work all the time. Nobody took it in this time: there is none, and waiting longer won't help. */
export class NoConnectorError extends TunnelTimeoutError {}
const NOBODY_MS = 3000;

export class TunnelHub {
  private queues = new Map<string, TunnelJob[]>();
  private pending = new Map<string, Pending>();
  private waiters: Waiter[] = [];
  /** Groups where nobody took the last job: the next one doesn't wait as long again, until a connector asks for work. */
  private silent = new Set<string>();
  /** connectorId -> last poll time; used to know which connectors are actively attached. */
  readonly attached = new Map<string, number>();
  /** Multi-replica: forward to the replica that holds a connector of the group (null = nobody). */
  forwarder?: (
    groupId: string,
    job: DistributiveOmit<TunnelJob, 'id'>,
    timeoutMs: number,
  ) => Promise<TunnelResult | null>;

  /** Several replicas: part of every job's id, so an answer that reaches another replica finds its way back. */
  replicaId = '';

  async dispatch(
    groupId: string,
    job: DistributiveOmit<TunnelJob, 'id'>,
    timeoutMs = 15_000,
    opts: { localOnly?: boolean } = {},
  ): Promise<TunnelResult> {
    const patience = this.silent.has(groupId) ? PICKUP_MS : NOBODY_MS;
    const nobody = () => {
      this.silent.add(groupId);
      return new NoConnectorError('no connector is asking for work');
    };
    if (!opts.localOnly && !this.forwarder) {
      const r = await this.dispatchLocal(groupId, job, timeoutMs, patience);
      if (!r) throw nobody();
      return r;
    }
    // Behind a load balancer every poll may reach another replica: what counts is where a connector waits now. So a job waits
    // here only for a moment, and then we look again who has a connector.
    if (opts.localOnly) {
      const r = await this.dispatchLocal(groupId, job, timeoutMs, PICKUP_MS);
      if (!r) throw new NotWaitingError('no connector is waiting here');
      return r;
    }
    const until = Date.now() + timeoutMs;
    for (;;) {
      const left = until - Date.now();
      if (left <= 0) throw new TunnelTimeoutError('connector did not respond in time');
      if (!this.waiters.some((w) => w.groupId === groupId)) {
        const r = await this.forwarder!(groupId, job, left);
        if (r) {
          this.silent.delete(groupId); // a connector is back, at another replica
          return r;
        }
      }
      const r = await this.dispatchLocal(groupId, job, Math.max(1, until - Date.now()), PICKUP_MS);
      if (r) return r;
      if (Date.now() - (until - timeoutMs) >= patience) throw nobody();
    }
  }

  /** null: nobody took the job within `pickupMs`; it is out of the queue again. */
  private dispatchLocal(
    groupId: string,
    job: DistributiveOmit<TunnelJob, 'id'>,
    timeoutMs: number,
    pickupMs?: number,
  ): Promise<TunnelResult | null> {
    const full = { ...job, id: `${this.replicaId ? `${this.replicaId}.` : ''}${randomUUID()}` } as TunnelJob;
    return new Promise<TunnelResult | null>((resolve, reject) => {
      const drop = () => {
        const p = this.pending.get(full.id);
        if (p) clearTimeout(p.timer);
        this.pending.delete(full.id);
        const q = this.queues.get(groupId);
        if (q)
          this.queues.set(
            groupId,
            q.filter((j) => j.id !== full.id),
          );
      };
      const timer = setTimeout(() => {
        drop();
        reject(new TunnelTimeoutError('connector did not respond in time'));
      }, timeoutMs);
      this.pending.set(full.id, { resolve, reject, timer, groupId });
      const w = this.waiters.find((x) => x.groupId === groupId);
      if (w) {
        this.removeWaiter(w);
        this.assign(full, w.connectorId);
        w.resolve([full]);
        return;
      }
      const q = this.queues.get(groupId) ?? [];
      q.push(full);
      this.queues.set(groupId, q);
      if (pickupMs !== undefined)
        setTimeout(() => {
          const p = this.pending.get(full.id);
          if (p && !p.connectorId) {
            drop();
            resolve(null);
          }
        }, pickupMs);
    });
  }

  private assign(job: TunnelJob, connectorId: string) {
    const p = this.pending.get(job.id);
    if (p) p.connectorId = connectorId;
  }
  private removeWaiter(w: Waiter) {
    clearTimeout(w.timer);
    this.waiters = this.waiters.filter((x) => x !== w);
  }

  /** `gone` aborts when the connector's connection closes: a job must not be handed to a poll nobody reads. */
  poll(connectorId: string, groupId: string, waitMs = 25_000, max = 16, gone?: AbortSignal): Promise<TunnelJob[]> {
    if (gone?.aborted) return Promise.resolve([]);
    this.attached.set(connectorId, Date.now());
    this.silent.delete(groupId);
    const q = this.queues.get(groupId) ?? [];
    if (q.length) {
      // A connector takes answers up to a certain size (MAX_CONTROL_ANSWER there): large ones go one or two at a time.
      let n = 1;
      for (let size = sizeOf(q[0]!); n < Math.min(max, q.length); n++) if ((size += sizeOf(q[n]!)) > POLL_BYTES) break;
      const jobs = q.splice(0, n);
      for (const j of jobs) this.assign(j, connectorId);
      return Promise.resolve(jobs);
    }
    // One outstanding poll per connector: a new poll supersedes the previous one.
    for (const w of this.waiters.filter((x) => x.connectorId === connectorId)) {
      this.removeWaiter(w);
      w.resolve([]);
    }
    return new Promise((resolve) => {
      const w: Waiter = {
        connectorId,
        groupId,
        resolve,
        timer: setTimeout(() => {
          this.removeWaiter(w);
          resolve([]);
        }, waitMs),
      };
      this.waiters.push(w);
      gone?.addEventListener(
        'abort',
        () => {
          if (this.waiters.includes(w)) {
            this.removeWaiter(w);
            resolve([]);
          }
        },
        { once: true },
      );
    });
  }

  /** Is this connector to answer that job? Asked before its answer (up to 15 MB) is read. */
  handedTo(connectorId: string, jobId: string): boolean {
    return this.pending.get(jobId)?.connectorId === connectorId;
  }

  /** Only the connector that received a job may answer it. */
  respond(connectorId: string, jobId: string, result: TunnelResult): boolean {
    const p = this.pending.get(jobId);
    if (!p || p.connectorId !== connectorId) return false;
    clearTimeout(p.timer);
    this.pending.delete(jobId);
    p.resolve(result);
    return true;
  }

  waitingConnectors(): string[] {
    return [...new Set(this.waiters.map((w) => w.connectorId))];
  }
  detach(connectorId: string) {
    this.attached.delete(connectorId);
    for (const w of this.waiters.filter((x) => x.connectorId === connectorId)) {
      this.removeWaiter(w);
      w.resolve([]);
    }
  }

  close() {
    for (const w of [...this.waiters]) {
      this.removeWaiter(w);
      w.resolve([]);
    }
    for (const [id, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error('shutting down'));
      this.pending.delete(id);
    }
  }
}
