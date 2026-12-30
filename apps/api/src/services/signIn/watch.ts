import type { Db } from '../../db/index.ts';
import { asSystem } from '../../db/scope.ts';

/**
 * Somebody else watches: the session starts when they say so, and ends when they stop looking. A browser slows down the timers
 * of a tab in the background to once a minute, so "stopped looking" is a little longer than that.
 */
export const watching = { waitMs: 10 * 60_000, awayMs: 90_000, everyMs: 2000 };
export const STOP_CHANNEL = 'dnb_session_stop';

/** Sessions that run on this replica, by the id of their recording: to end them at once, whoever asks on whichever replica. */
export class LiveSessions {
  private live = new Map<string, (reason: string) => void>();
  add(id: string, end: (reason: string) => void) {
    this.live.set(id, end);
    return () => {
      this.live.delete(id);
    };
  }
  stop(id: string) {
    this.live.get(id)?.('ended by an administrator');
  }
}
export const stopSession = (db: Db, id: string) =>
  asSystem(() => db.query(`SELECT pg_notify('${STOP_CHANNEL}', $1)`, [id]));

/** Resolves when somebody watches; rejects with words for the person. From then on `lost` is called if they stop looking. */
export function watcher(db: Db, id: string, lost: (why: string) => void): { ready: Promise<void>; close: () => void } {
  let timer: NodeJS.Timeout;
  let closed = false;
  let started = false;
  const until = Date.now() + watching.waitMs;
  let failures = 0;
  const close = () => {
    closed = true;
    clearTimeout(timer);
  };
  const ready = new Promise<void>((resolve, reject) => {
    const look = async () => {
      try {
        const r = await asSystem(() =>
          db.one<{ on: boolean; here: boolean }>(
            `SELECT watched_at IS NOT NULL AS on, COALESCE(watch_seen_at > now() - make_interval(secs => $2), false) AS here FROM session_recordings WHERE id = $1`,
            [id, watching.awayMs / 1000],
          ),
        );
        failures = 0;
        if (closed) return;
        if (!started && r?.on && r.here) {
          started = true;
          resolve();
        } else if (!started && Date.now() > until) {
          close();
          reject(new Error('Nobody was there to watch this session. Ask a colleague, and connect again.'));
          return;
        } else if (started && !r?.here) {
          close();
          lost('nobody watches this session any more');
          return;
        }
      } catch {
        if (started && ++failures * watching.everyMs > watching.awayMs) {
          close();
          lost('it could not be checked whether somebody watches');
          return;
        }
      }
      if (!closed) {
        timer = setTimeout(() => void look(), watching.everyMs);
        timer.unref();
      }
    };
    void look();
  });
  ready.catch(() => undefined);
  return { ready, close };
}
