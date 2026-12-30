/** As many connections to apps as are allowed are open. Nothing is wrong with the app or the person's access. */
export class BusyError extends Error {
  readonly code = 'DNB_BUSY';
}

/**
 * How many connections to apps may be open at once, through this copy of DNB: in all, for one organization (half of them) and for one
 * person or agent. Each costs memory here, and a socket at the connector and at the app. So nobody can use up what the others need, and
 * when it is full, new ones are refused while those that are open go on.
 */
export class StreamBudget {
  private all = 0;
  private by = new Map<string, number>();
  private readonly max: { all: number; tenant: number; one: number };
  /** Closes what is open without being used (kept for the next request). */
  makeRoom: () => void = () => undefined;
  private readonly refused: (limit: string) => void;
  constructor(max: number, refused: (limit: string) => void = () => undefined) {
    this.max = { all: max, tenant: Math.ceil(max / 2), one: Math.min(1000, Math.ceil(max / 4)) };
    this.refused = refused;
  }
  get open() {
    return this.all;
  }
  private over(tenantId: string, who: string): 'person' | 'organization' | 'all' | undefined {
    if ((this.by.get(who) ?? 0) >= this.max.one) return 'person';
    if ((this.by.get(tenantId) ?? 0) >= this.max.tenant) return 'organization';
    return this.all >= this.max.all ? 'all' : undefined;
  }
  /** Takes one, or throws. What it returns gives it back; more than once does no harm. */
  async take(tenantId: string, principal: string): Promise<() => void> {
    const who = `${tenantId}|${principal}`;
    if (this.over(tenantId, who)) {
      this.makeRoom();
      await new Promise((ok) => setImmediate(ok)); // sockets end in the next turn
    }
    const limit = this.over(tenantId, who);
    if (limit) {
      this.refused(limit);
      throw new BusyError(
        limit === 'person'
          ? `You have ${this.max.one} connections open at the same time. Close some, then try again.`
          : 'DNB has as many connections open as it can at the moment. Try again in a moment.',
      );
    }
    const add = (n: number) => {
      this.all += n;
      for (const k of [tenantId, who]) {
        const now = (this.by.get(k) ?? 0) + n;
        if (now > 0) this.by.set(k, now);
        else this.by.delete(k);
      }
    };
    add(1);
    let given = false;
    return () => {
      if (given) return;
      given = true;
      add(-1);
    };
  }
}
