/**
 * Remembers things for a while, and not more than `max` of them. What is too old goes first, then what was written longest ago: never
 * everything at once, which would send every session to the database in the same moment. Forgetting only costs a new look.
 */
export class Recent<V> {
  private items = new Map<string, { at: number; v: V }>();
  private readonly max: number;
  private readonly ms: number;
  constructor(max: number, ms: number) {
    this.max = max;
    this.ms = ms;
  }
  get(key: string, now = Date.now()): V | undefined {
    const x = this.items.get(key);
    return x && now - x.at < this.ms ? x.v : undefined;
  }
  set(key: string, v: V, now = Date.now()): void {
    // Written last, so at the end: the oldest are always in front.
    this.items.delete(key);
    this.items.set(key, { at: now, v });
    for (const [k, x] of this.items) {
      if (this.items.size <= this.max && now - x.at < this.ms) break;
      this.items.delete(k);
    }
  }
  delete(key: string): void {
    this.items.delete(key);
  }
  get size(): number {
    return this.items.size;
  }
}
