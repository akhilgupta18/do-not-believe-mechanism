import type { Db } from '../db/index.ts';

/**
 * Has the person stopped using DNB for longer than the idle time-out? It holds for open apps and tunnels as it does for the
 * console. The database is asked only when this replica hasn't seen the session within the time: long-lived connections check
 * every few seconds, and must not cost a query each time.
 */
export class IdleCheck {
  private seen = new Map<string, number>();
  private db: Db;
  private ms: number;
  constructor(db: Db, minutes: number) {
    this.db = db;
    this.ms = minutes * 60_000;
  }
  used(sessionId: string) {
    if (this.seen.size > 100_000) this.seen.clear();
    this.seen.set(sessionId, Date.now());
  }
  async idle(sessionId: string): Promise<boolean> {
    if (Date.now() - (this.seen.get(sessionId) ?? 0) <= this.ms) return false;
    const r = await this.db.one<{ at: Date }>(`SELECT last_seen_at AS at FROM user_sessions WHERE id = $1`, [
      sessionId,
    ]);
    if (!r || Date.now() - new Date(r.at).getTime() > this.ms) return true;
    if (this.seen.size > 100_000) this.seen.clear();
    this.seen.set(sessionId, new Date(r.at).getTime());
    return false;
  }
}
