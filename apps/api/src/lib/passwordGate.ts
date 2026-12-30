import { availableParallelism } from 'node:os';
import { AppError } from './errors.ts';

const busy = () =>
  new AppError(
    'RATE_LIMITED',
    'Very many sign-ins are going on right now. Try again in a minute, or use a passkey or single sign-on.',
  );

/**
 * Password checks are slow on purpose (scrypt), so a flood of guesses could keep the processor busy for minutes and everyone
 * else waiting. Only a few run at a time (the rest of the server keeps working), known browsers go first, and when the
 * queue is full the answer comes at once instead of after the page has timed out.
 */
export class PasswordGate {
  private running = 0;
  private first: (() => void)[] = [];
  private others: (() => void)[] = [];
  private atOnce: number;
  private maxWaiting: number;
  constructor(atOnce = Math.min(3, Math.max(2, availableParallelism() - 1)), maxWaiting = 100) {
    this.atOnce = atOnce;
    this.maxWaiting = maxWaiting;
  }

  /** Before any database work: an unknown browser that would not get a place is refused at once. */
  refuseIfFull(): void {
    if (this.running >= this.atOnce && this.others.length >= this.maxWaiting) throw busy();
  }

  async run<T>(known: boolean, check: () => Promise<T>): Promise<T> {
    if (this.running >= this.atOnce) {
      const queue = known ? this.first : this.others;
      if (queue.length >= this.maxWaiting) throw busy();
      await new Promise<void>((go) => queue.push(go)); // the place is handed over, so `running` stays as it is
    } else this.running++;
    try {
      return await check();
    } finally {
      const next = this.first.shift() ?? this.others.shift();
      if (next) next();
      else this.running--;
    }
  }
}
export const passwordGate = new PasswordGate();
