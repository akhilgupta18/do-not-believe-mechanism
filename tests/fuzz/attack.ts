import { expect } from 'vitest';

/**
 * Attacks on what DNB reads from strangers, with messages nobody would write: valid ones that are broken at random, put together
 * wrongly, and cut into random pieces. A test names what must hold for every one of them (no other error than its own, recorded
 * before it is sent, the same answer however it was cut).
 *
 * The usual run is short and always the same. `make fuzz` takes minutes for each target and other numbers every time; what it
 * finds is printed with its number, and FUZZ_SEED=<number> shows it again.
 */
const MS = Number(process.env.FUZZ_MS ?? 250);
const FIRST = Number(process.env.FUZZ_SEED ?? 1);
const ONE = process.env.FUZZ_ONE === '1';

/** Random numbers that can be repeated (mulberry32). */
export class Dice {
  private s: number;
  readonly seed: number;
  constructor(seed: number) {
    this.seed = seed;
    this.s = seed >>> 0;
  }
  next(): number {
    this.s = (this.s + 0x6d2b79f5) >>> 0;
    let t = this.s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  }
  /** 0 … n - 1 */
  int(n: number): number {
    return Math.floor(this.next() * n);
  }
  chance(p: number): boolean {
    return this.next() < p;
  }
  pick<T>(list: readonly T[]): T {
    return list[this.int(list.length)]!;
  }
  bytes(n: number): Buffer {
    return Buffer.from(Array.from({ length: n }, () => this.int(256)));
  }
  some<T>(max: number, make: () => T): T[] {
    return Array.from({ length: this.int(max + 1) }, make);
  }
}

/** Numbers at which programs that count go wrong. */
const EDGES = [
  0, 1, 2, 3, 4, 5, 7, 8, 0x7e, 0x7f, 0x80, 0xfb, 0xfc, 0xfd, 0xfe, 0xff, 0x7fff, 0x8000, 0xffff, 0xffffff, 0x7fffffff,
  0x80000000, 0xfffffffb, 0xffffffff,
];

/** One valid message, broken in one to four places. */
export function broken(d: Dice, seeds: readonly Buffer[]): Buffer {
  let b = Buffer.from(d.pick(seeds));
  for (let n = 1 + d.int(4); n > 0; n--) {
    const at = d.int(b.length + 1);
    switch (d.int(9)) {
      case 0:
        if (b.length) b[at % b.length]! ^= 1 << d.int(8);
        break;
      case 1:
        if (b.length) b[at % b.length] = d.pick(EDGES) & 0xff;
        break;
      case 2:
        b = b.subarray(0, at);
        break;
      case 3:
        b = Buffer.concat([b.subarray(0, at), d.bytes(1 + d.int(8)), b.subarray(at)]);
        break;
      case 4:
        b = Buffer.concat([b.subarray(0, at), b.subarray(Math.min(b.length, at + 1 + d.int(8)))]);
        break;
      case 5: {
        const o = d.pick(seeds);
        b = Buffer.concat([b.subarray(0, at), o.subarray(d.int(o.length + 1))]);
        break;
      }
      case 6:
        if (b.length >= 4) {
          const i = d.int(b.length - 3);
          const v = d.pick(EDGES);
          if (d.chance(0.5)) b.writeUInt32BE(v, i);
          else b.writeUInt32LE(v, i);
        }
        break;
      case 7:
        if (b.length >= 3) {
          const i = d.int(b.length - 2);
          b.writeUIntLE(d.pick(EDGES) & 0xffffff, i, 3);
        }
        break;
      default: {
        const from = d.int(b.length + 1);
        b = Buffer.concat([b, b.subarray(from, from + d.int(64))]);
      }
    }
  }
  return b;
}

/** The same for text: also with what other readers understand differently. */
const ODD = [
  '\0',
  '\r',
  '\n',
  '\r\n',
  ' ',
  '\t',
  '\u00a0',
  '\u2028',
  '\ufeff',
  '\u0130',
  '\u017f',
  '\u212a',
  '%00',
  '%2e',
  '%2F',
  '%5c',
  '%',
  '..',
  '/',
  '\\',
  '//',
  ';',
  '"',
  "'",
  '`',
  '<',
  '&',
  '{',
  '}',
  '[',
  ']',
  ':',
  ',',
  '\ud800',
  '😀',
  'x'.repeat(300),
  '-1',
  '1e999',
  '__proto__',
  'constructor',
  '*',
];
export function brokenText(d: Dice, seeds: readonly string[]): string {
  let s = d.pick(seeds);
  for (let n = 1 + d.int(4); n > 0; n--) {
    const at = d.int(s.length + 1);
    const cut = at + 1 + d.int(6);
    const odd = d.pick(ODD);
    s = d.pick([
      () => s.slice(0, at) + odd + s.slice(at),
      () => s.slice(0, at) + s.slice(cut),
      () => s.slice(0, at),
      () => s.slice(0, at) + d.pick(seeds).slice(d.int(8)),
      () => s.slice(0, at) + s.slice(at, cut).toUpperCase() + s.slice(cut),
      () => s + odd.repeat(1 + d.int(3)),
      () => s.slice(0, at) + s.slice(d.int(at + 1), at) + s.slice(at),
    ])();
  }
  return s;
}

/** Any JSON value, or one like the example with a few places changed. */
export function brokenJson(d: Dice, like: unknown, depth = 0): unknown {
  const wild = () =>
    d.pick<unknown>([
      null,
      true,
      false,
      0,
      -1,
      1.5,
      1e308,
      2 ** 53,
      '',
      'x',
      '\0',
      '😀',
      '\ud800',
      'x'.repeat(500),
      [],
      {},
      [[]],
      [null],
      { a: 1 },
      ' ',
      '..',
      '%',
      '9'.repeat(40),
      '2026-02-30T25:61:00Z',
      '__proto__',
    ]);
  if (depth > 6 || d.chance(0.12)) return wild();
  if (Array.isArray(like)) {
    const out = like.map((x) => brokenJson(d, x, depth + 1));
    if (d.chance(0.15)) out.push(wild());
    if (d.chance(0.05) && out.length) out.push(...Array.from({ length: 30 }, () => out[0]));
    return out;
  }
  if (like && typeof like === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(like))
      if (!d.chance(0.08)) out[d.chance(0.03) ? k.toUpperCase() : k] = d.chance(0.5) ? v : brokenJson(d, v, depth + 1);
    if (d.chance(0.05)) out[d.pick(['extra', '__proto__x', 'constructor', ''])] = wild();
    return out;
  }
  if (typeof like === 'string') return d.chance(0.6) ? brokenText(d, [like]) : wild();
  return d.chance(0.5) ? like : wild();
}

/** The bytes in random pieces, from one at a time to all at once. */
export function pieces(d: Dice, b: Buffer): Buffer[] {
  const out: Buffer[] = [];
  const most = d.pick([1, 2, 5, 40, 1000, b.length + 1]);
  for (let at = 0; at < b.length;) {
    const n = 1 + d.int(most);
    out.push(Buffer.from(b.subarray(at, at + n)));
    at += n;
  }
  return out;
}

/** What `check` says must hold, for as many random cases as fit into the time. `slowMs`: no single one may hold up everybody else longer. */
export async function attack(
  check: (d: Dice) => unknown,
  o: { slowMs?: number; atLeast?: number } = {},
): Promise<number> {
  const strays: unknown[] = [];
  const stray = (e: unknown) => {
    strays.push(e);
  };
  process.on('unhandledRejection', stray);
  process.on('uncaughtException', stray);
  const until = performance.now() + MS;
  let n = 0;
  let seed = FIRST;
  try {
    for (; n < (o.atLeast ?? 50) || performance.now() < until; n++, seed++) {
      const began = performance.now();
      try {
        const r = check(new Dice(seed));
        if (r instanceof Promise) await r;
        if (strays.length) throw strays[0];
        expect(performance.now() - began, 'this held up everybody else').toBeLessThan(o.slowMs ?? 1000);
      } catch (e) {
        (e as Error).message = `FUZZ_SEED=${seed} FUZZ_ONE=1 shows this again: ${(e as Error).message}`;
        throw e;
      }
      if (ONE) break;
    }
    await new Promise((r) => {
      setImmediate(r);
    });
    if (strays.length) throw strays[0];
  } finally {
    process.off('unhandledRejection', stray);
    process.off('uncaughtException', stray);
  }
  if (process.env.FUZZ_MS) console.log(`${expect.getState().currentTestName}: ${n} cases`);
  return n;
}
