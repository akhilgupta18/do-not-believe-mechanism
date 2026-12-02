import { randomUUID } from 'node:crypto';

/**
 * Outbound-only tunnel broker (control-plane side).
 *
 * Connectors never accept inbound connections. They long-poll the broker for work over HTTPS
 * (GET /connector/v1/poll) and post results back (POST /connector/v1/respond/:id). The broker
 * queues jobs per connector group and hands each job to exactly one connector.
 *
 * This is the "tunnel abstraction": `dispatch()` is the only interface the access broker uses.
 * A production deployment can swap the transport for persistent HTTP/2 or WebSocket streams
 * carrying mTLS-authenticated, multiplexed byte streams (see docs/connector-model.md) without
 * touching the broker. In a multi-replica control plane the queue moves to Redis streams.
 */

export interface TunnelTarget { host: string; port: number; protocol: string }
export type TunnelJob =
  | { id: string; kind: 'http'; appId: string; target: TunnelTarget; method: string; path: string; headers: Record<string, string>; bodyB64?: string }
  | { id: string; kind: 'probe'; appId: string; target: TunnelTarget };

export interface TunnelResult { ok: boolean; status?: number; headers?: Record<string, string>; setCookies?: string[]; bodyB64?: string; latencyMs?: number; error?: string }

type DistributiveOmit<T, K extends keyof any> = T extends unknown ? Omit<T, K> : never;

interface Pending { resolve: (r: TunnelResult) => void; reject: (e: Error) => void; timer: NodeJS.Timeout; connectorId?: string; groupId: string }
interface Waiter { connectorId: string; groupId: string; resolve: (jobs: TunnelJob[]) => void; timer: NodeJS.Timeout }

export class TunnelTimeoutError extends Error {}

export class TunnelHub {
  private queues = new Map<string, TunnelJob[]>();
  private pending = new Map<string, Pending>();
  private waiters: Waiter[] = [];
  /** connectorId -> last poll time; used to know which connectors are actively attached. */
  readonly attached = new Map<string, number>();
  /** groupId -> last time a connector of that group polled THIS replica. */
  private groupSeen = new Map<string, number>();
  /** Multi-replica: forward to the replica that holds a connector of the group (null = nobody). */
  forwarder?: (groupId: string, job: DistributiveOmit<TunnelJob, 'id'>, timeoutMs: number) => Promise<TunnelResult | null>;

  /** True if a connector of this group is (or very recently was) attached to this replica. */
  hasLocal(groupId: string): boolean {
    return this.waiters.some((w) => w.groupId === groupId) || Date.now() - (this.groupSeen.get(groupId) ?? 0) < 40_000;
  }

  async dispatch(groupId: string, job: DistributiveOmit<TunnelJob, 'id'>, timeoutMs = 15_000, opts: { localOnly?: boolean } = {}): Promise<TunnelResult> {
    if (!opts.localOnly && this.forwarder && !this.hasLocal(groupId)) {
      const r = await this.forwarder(groupId, job, timeoutMs);
      if (r) return r;
    }
    return this.dispatchLocal(groupId, job, timeoutMs);
  }

  private dispatchLocal(groupId: string, job: DistributiveOmit<TunnelJob, 'id'>, timeoutMs: number): Promise<TunnelResult> {
    const full = { ...job, id: randomUUID() } as TunnelJob;
    return new Promise<TunnelResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(full.id);
        const q = this.queues.get(groupId); if (q) this.queues.set(groupId, q.filter((j) => j.id !== full.id));
        reject(new TunnelTimeoutError('connector did not respond in time'));
      }, timeoutMs);
      this.pending.set(full.id, { resolve, reject, timer, groupId });
      const w = this.waiters.find((x) => x.groupId === groupId);
      if (w) { this.removeWaiter(w); this.assign(full, w.connectorId); w.resolve([full]); }
      else { const q = this.queues.get(groupId) ?? []; q.push(full); this.queues.set(groupId, q); }
    });
  }

  private assign(job: TunnelJob, connectorId: string) { const p = this.pending.get(job.id); if (p) p.connectorId = connectorId; }
  private removeWaiter(w: Waiter) { clearTimeout(w.timer); this.waiters = this.waiters.filter((x) => x !== w); }

  /** `gone` aborts when the connector's connection closes: a job must not be handed to a poll nobody reads. */
  poll(connectorId: string, groupId: string, waitMs = 25_000, max = 16, gone?: AbortSignal): Promise<TunnelJob[]> {
    if (gone?.aborted) return Promise.resolve([]);
    this.attached.set(connectorId, Date.now());
    this.groupSeen.set(groupId, Date.now());
    const q = this.queues.get(groupId) ?? [];
    if (q.length) {
      const jobs = q.splice(0, max);
      for (const j of jobs) this.assign(j, connectorId);
      return Promise.resolve(jobs);
    }
    // One outstanding poll per connector: a new poll supersedes the previous one.
    for (const w of this.waiters.filter((x) => x.connectorId === connectorId)) { this.removeWaiter(w); w.resolve([]); }
    return new Promise((resolve) => {
      const w: Waiter = { connectorId, groupId, resolve, timer: setTimeout(() => { this.removeWaiter(w); resolve([]); }, waitMs) };
      this.waiters.push(w);
      gone?.addEventListener('abort', () => { if (this.waiters.includes(w)) { this.removeWaiter(w); resolve([]); } }, { once: true });
    });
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

  detach(connectorId: string) {
    this.attached.delete(connectorId);
    for (const w of this.waiters.filter((x) => x.connectorId === connectorId)) { this.removeWaiter(w); w.resolve([]); }
  }

  close() {
    for (const w of [...this.waiters]) { this.removeWaiter(w); w.resolve([]); }
    for (const [id, p] of this.pending) { clearTimeout(p.timer); p.reject(new Error('shutting down')); this.pending.delete(id); }
  }
}
