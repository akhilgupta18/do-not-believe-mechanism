import { createHash, createHmac, pbkdf2, randomBytes, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import type { Socket } from 'node:net';
import { isIP } from 'node:net';
import type { Duplex } from 'node:stream';
import tls from 'node:tls';
import { promisify } from 'node:util';
import type { DatabaseSettings } from './settings.ts';

/** Just enough of the PostgreSQL protocol (version 3.0) to sign in with SCRAM, and to run statements of our own. */
const derive = promisify(pbkdf2);
const hmac = (k: Buffer, d: string) => createHmac('sha256', k).update(d).digest();
const sha = (d: Buffer) => createHash('sha256').update(d).digest();
export const SSL_REQUEST = 80877103;
export const GSS_REQUEST = 80877104;
export const CANCEL_REQUEST = 80877102;
const PROTOCOL_3 = 196608;
const MAX_MESSAGE = 1024 * 1024; // of the messages read here; what passes between the person and the database is not limited
const MAX_ITERATIONS = 1_000_000;

export class PostgresError extends Error {
  readonly code: string;
  constructor(message: string, code = '') {
    super(message);
    this.code = code;
  }
}

/**
 * Exactly n bytes; the rest goes back into the stream for whoever reads next. What has arrived is taken out while waiting for
 * more: a stream that still holds something says "readable" again at once, and waiting for that would never let anything else run.
 */
export async function take(s: Duplex, n: number): Promise<Buffer> {
  if (!n) return Buffer.alloc(0);
  const parts: Buffer[] = [];
  let have = 0;
  for (;;) {
    const b = s.read() as Buffer | null;
    if (b) {
      parts.push(b);
      have += b.length;
      if (have < n) continue;
      const all = parts.length === 1 ? b : Buffer.concat(parts);
      if (have > n) s.unshift(all.subarray(n));
      return all.subarray(0, n);
    }
    if (s.readableEnded || s.destroyed) throw new PostgresError('the connection ended');
    const gone = new AbortController();
    try {
      await Promise.race([
        once(s, 'readable', { signal: gone.signal }),
        once(s, 'end', { signal: gone.signal }),
        once(s, 'close', { signal: gone.signal }),
      ]);
    } finally {
      gone.abort();
    }
  }
}
/** A server that takes the connection and then says nothing must not hold up a session, its end, or a test for ever. */
export const ANSWER_MS = 30_000;
export async function within<T>(work: Promise<T>, giveUp: () => void, ms = ANSWER_MS): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_r, reject) => {
    timer = setTimeout(() => {
      reject(new PostgresError('the server did not answer in time'));
      giveUp();
    }, ms);
  });
  try {
    return await Promise.race([work, late]);
  } finally {
    clearTimeout(timer);
  }
}
/** Text as it was sent. What isn't UTF-8 (a program with another character set) is kept byte for byte, one letter for each. */
export function textOf(b: Buffer): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b);
  } catch {
    return b.toString('latin1');
  }
}

export async function takeMessage(s: Duplex): Promise<{ type: string; body: Buffer }> {
  const h = await take(s, 5);
  const n = h.readUInt32BE(1) - 4;
  if (n < 0 || n > MAX_MESSAGE) throw new PostgresError('not a PostgreSQL message');
  return { type: String.fromCharCode(h[0]!), body: await take(s, n) };
}
/** A number in a message; a server that sends less than it has to is no PostgreSQL server. */
export function int32At(b: Buffer, at = 0): number {
  if (at < 0 || at + 4 > b.length) throw new PostgresError('not a PostgreSQL message');
  return b.readInt32BE(at);
}
export function message(type: string, body: Buffer): Buffer {
  const h = Buffer.alloc(5);
  h.write(type, 0, 'latin1');
  h.writeUInt32BE(body.length + 4, 1);
  return Buffer.concat([h, body]);
}
/** The first message of a connection has no type. */
export function firstMessage(code: number, body: Buffer = Buffer.alloc(0)): Buffer {
  const h = Buffer.alloc(8);
  h.writeUInt32BE(body.length + 8, 0);
  h.writeUInt32BE(code, 4);
  return Buffer.concat([h, body]);
}
export const cstrings = (...s: string[]) => Buffer.from(s.map((x) => `${x}\0`).join(''));
/** ErrorResponse and NoticeResponse: fields with a letter each. */
export function errorFields(body: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of body.toString('utf8').split('\0')) if (f) out[f[0]!] = f.slice(1);
  return out;
}
const failed = (body: Buffer) => {
  const f = errorFields(body);
  return new PostgresError(f.M ?? 'the database refused', f.C);
};

async function encrypt(raw: Duplex, host: string, s: Pick<DatabaseSettings, 'tls' | 'ca'>): Promise<Duplex> {
  if (s.tls === 'off') return raw;
  raw.write(firstMessage(SSL_REQUEST));
  if ((await take(raw, 1)).toString() !== 'S')
    throw new PostgresError('the database offers no TLS, but this app requires it');
  if (raw.readableLength) throw new PostgresError('the database sent data before TLS began');
  return overTls(raw, host, s);
}
export async function overTls(raw: Duplex, host: string, s: Pick<DatabaseSettings, 'tls' | 'ca'>): Promise<Duplex> {
  const c = tls.connect({
    socket: raw as unknown as Socket,
    host,
    ...(isIP(host) ? {} : { servername: host }),
    rejectUnauthorized: s.tls === 'verify',
    ...(s.ca ? { ca: s.ca } : {}),
  });
  c.on('error', () => undefined);
  await once(c, 'secureConnect').catch((e: Error) => {
    throw new PostgresError(`TLS to the database failed: ${e.message}`);
  });
  return c;
}

/** SCRAM-SHA-256 (RFC 7677). Any other way to ask for the password would show it, or something as good, to whoever answers. */
async function scram(c: Duplex, mechanisms: Buffer, password: string) {
  if (!mechanisms.toString().split('\0').includes('SCRAM-SHA-256'))
    throw new PostgresError('the database offers no SCRAM-SHA-256');
  const nonce = randomBytes(18).toString('base64');
  const first = `n=,r=${nonce}`;
  const hello = Buffer.from(`n,,${first}`);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(hello.length);
  c.write(message('p', Buffer.concat([cstrings('SCRAM-SHA-256'), len, hello])));
  const step = async (code: number) => {
    const m = await takeMessage(c);
    if (m.type === 'E') throw failed(m.body);
    if (m.type !== 'R' || int32At(m.body) !== code) throw new PostgresError('unexpected answer while signing in');
    return m.body.subarray(4).toString();
  };
  const challenge = await step(11);
  const v = Object.fromEntries(challenge.split(',').map((p) => [p[0], p.slice(2)])) as Record<string, string>;
  const rounds = Number(v.i);
  if (!v.r?.startsWith(nonce) || v.r === nonce || !v.s || !(rounds >= 1 && rounds <= MAX_ITERATIONS))
    throw new PostgresError('unexpected answer while signing in');
  const salted = await derive(password.normalize('NFKC'), Buffer.from(v.s, 'base64'), rounds, 32, 'sha256');
  const last = `c=biws,r=${v.r}`;
  const all = `${first},${challenge},${last}`;
  const client = hmac(salted, 'Client Key');
  const signature = hmac(sha(client), all);
  c.write(
    message('p', Buffer.from(`${last},p=${Buffer.from(client.map((b, i) => b ^ signature[i]!)).toString('base64')}`)),
  );
  const proof = Buffer.from(/^v=([^,]+)/.exec(await step(12))?.[1] ?? '', 'base64');
  const expected = hmac(hmac(salted, 'Server Key'), all);
  if (proof.length !== expected.length || !timingSafeEqual(proof, expected))
    throw new PostgresError('the database could not prove that it knows the password');
}
/** What PostgreSQL stores for a password: so the password itself is in no statement, and in no log of the database. */
export async function scramVerifier(password: string): Promise<string> {
  const salt = randomBytes(16);
  const salted = await derive(password, salt, 4096, 32, 'sha256');
  return `SCRAM-SHA-256$4096:${salt.toString('base64')}$${sha(hmac(salted, 'Client Key')).toString('base64')}:${hmac(salted, 'Server Key').toString('base64')}`;
}

export interface Login {
  user: string;
  password: string;
  database: string;
  params?: Record<string, string>;
}
/** Signed in; what the database says next (its settings, the cancel key, "ready") is not read yet. */
export async function postgresSignIn(
  raw: Duplex,
  host: string,
  s: Pick<DatabaseSettings, 'tls' | 'ca'>,
  l: Login,
): Promise<Duplex> {
  const c = await encrypt(raw, host, s);
  c.write(
    firstMessage(
      PROTOCOL_3,
      Buffer.concat([
        cstrings('user', l.user, 'database', l.database, ...Object.entries(l.params ?? {}).flat()),
        Buffer.from([0]),
      ]),
    ),
  );
  for (;;) {
    const m = await takeMessage(c);
    if (m.type === 'E') throw failed(m.body);
    if (m.type !== 'R') continue;
    const how = int32At(m.body);
    if (how === 0) return c;
    if (how !== 10)
      throw new PostgresError(
        'the database asks for the password in an unsafe way: it must use scram-sha-256 (pg_hba.conf)',
      );
    await scram(c, m.body.subarray(4), l.password);
  }
}
export async function sendCancel(raw: Duplex, host: string, s: Pick<DatabaseSettings, 'tls' | 'ca'>, key: Buffer) {
  const c = await encrypt(raw, host, s);
  c.end(firstMessage(CANCEL_REQUEST, key));
  c.resume();
  await within(once(c, 'close'), () => c.destroy());
}

/** Statements of our own; text values only. The connection must be signed in. */
export class PostgresAdmin {
  private readonly c: Duplex;
  private ready?: Promise<unknown>;
  constructor(c: Duplex) {
    this.c = c;
  }
  private async untilReady(): Promise<(string | null)[][]> {
    const rows: (string | null)[][] = [];
    let error: PostgresError | undefined;
    for (;;) {
      // After a fatal error the database hangs up: its reason counts, not that.
      const { type, body } = await takeMessage(this.c).catch((e: unknown) => {
        throw error ?? e;
      });
      if (type === 'E') error ??= failed(body);
      if (type === 'D') rows.push(readRow(body));
      if (type === 'Z') {
        if (error) throw error;
        return rows;
      }
    }
  }
  async run(sql: string): Promise<(string | null)[][]> {
    this.ready ??= this.untilReady();
    await this.ready;
    this.c.write(message('Q', cstrings(sql)));
    return this.untilReady();
  }
  close() {
    this.c.end(message('X', Buffer.alloc(0)));
    this.c.resume();
  }
}
function readRow(b: Buffer): (string | null)[] {
  const out: (string | null)[] = [];
  let at = 2;
  if (b.length < 2) throw new PostgresError('not a PostgreSQL message');
  for (let i = b.readUInt16BE(0); i > 0; i--) {
    const n = int32At(b, at);
    at += 4;
    if (at + n > b.length) throw new PostgresError('not a PostgreSQL message');
    if (n < 0) out.push(null);
    else {
      out.push(b.toString('utf8', at, at + n));
      at += n;
    }
  }
  return out;
}
export const literal = (s: string) => {
  if (s.includes('\0')) throw new PostgresError('a name contains a zero byte');
  const q = `'${s.replaceAll("'", "''").replaceAll('\\', '\\\\')}'`;
  return s.includes('\\') ? ` E${q}` : q;
};
