/** From here on a run counts as stuck, and that is said. Queries and calls to others all have a time limit far below this. */
export const STUCK_MS = 15 * 60_000;

export interface Watch {
  /** A job is stuck (true), or has ended after all. */ stuck?: (job: string, stuck: boolean) => void;
  log?: (text: string, e?: unknown) => void;
}

/**
 * Runs a job again and again, but never twice at once in this process: while one run goes on, its turns are left out, however long that
 * takes. Nothing here can stop a run from outside, so starting another one would mean two. (Which copy of DNB does a job is decided by
 * leases in the database, not here.) A failure is written down with `failed`, and the next turn tries again.
 */
export function every(ms: number, job: () => Promise<unknown>, failed: string, w: Watch = {}): NodeJS.Timeout {
  const log = w.log ?? console.error;
  let since: number | undefined;
  let said = 0;
  return setInterval(() => {
    if (since !== undefined) {
      const minutes = Math.floor((Date.now() - since) / 60_000);
      if (Date.now() - since < STUCK_MS * (said + 1)) return;
      said++;
      if (said === 1) w.stuck?.(failed, true);
      log(
        `${failed}: it has been running for ${minutes} minutes, and won't start again before it ends. Restart DNB if this lasts`,
      );
      return;
    }
    since = Date.now();
    // In a function of its own: a job that throws before it returns a promise counts as failed, too.
    void (async () => job())()
      .catch((e: unknown) => log(failed, e))
      .finally(() => {
        since = undefined;
        if (said) w.stuck?.(failed, false);
        said = 0;
      });
  }, ms);
}
