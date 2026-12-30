/** Databases and programs that don't keep to their protocol, or lie: DNB gives nothing away, and says why it stopped. */
import { createHmac, createPublicKey, pbkdf2Sync, randomBytes, verify } from 'node:crypto';
import { duplexPair, type Duplex } from 'node:stream';
import { describe, expect, it } from 'vitest';
import {
  errorPacket,
  Fields,
  FLAG,
  greet,
  mysqlSignIn,
  okPacket,
  packet,
  readGreeting,
  readHello,
  takePacket,
} from '../../apps/api/src/services/signIn/mysqlClient.ts';
import { MysqlUsers } from '../../apps/api/src/services/signIn/mysqlGateway.ts';
import { literal, message, postgresSignIn, takeMessage } from '../../apps/api/src/services/signIn/postgresClient.ts';
import { MessageTap, TemporaryUsers } from '../../apps/api/src/services/signIn/postgresGateway.ts';

const PASSWORD = 'the-management-password';
const settings = { user: 'manager', role: 'team', database: 'shop', tls: 'off' as const };
/** What the other side got: nothing in it may hold the password. */
const listen = (s: Duplex) => {
  const got: Buffer[] = [];
  s.on('data', (d: Buffer) => got.push(d));
  return () => Buffer.concat(got);
};

describe("a PostgreSQL server that isn't what it should be", () => {
  const R = (code: number, body = Buffer.alloc(0)) => {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(code);
    return message('R', Buffer.concat([c, body]));
  };
  /** Signs in to a server that sends these bytes, one after the other, each after something came from us. */
  const against = async (answers: Buffer[], tls: 'off' | 'require' = 'off') => {
    const [ours, theirs] = duplexPair();
    const got = listen(theirs);
    const list = [...answers];
    theirs.on('data', () => {
      const a = list.shift();
      if (a) theirs.write(a);
    });
    const e = await postgresSignIn(
      ours,
      'db.corp',
      { tls },
      { user: 'manager', password: PASSWORD, database: 'shop' },
    ).then(
      () => new Error('signed in'),
      (x: Error) => x,
    );
    expect(got().includes(PASSWORD)).toBe(false);
    return e.message;
  };
  it('asks for the password in the clear, or as MD5: it gets neither', async () => {
    expect(await against([R(3)])).toMatch(/unsafe way/);
    expect(await against([R(5, Buffer.from('salt'))])).toMatch(/unsafe way/);
    expect(await against([R(10, Buffer.from('SCRAM-SHA-1\0\0'))])).toMatch(/offers no SCRAM-SHA-256/);
  });
  it('no TLS where it is required, or words slipped in before it begins', async () => {
    expect(await against([Buffer.from('N')], 'require')).toMatch(/offers no TLS/);
    expect(await against([Buffer.from('SEXTRA')], 'require')).toMatch(/before TLS began/);
  });
  it('messages of an impossible length, and refusals in its own words', async () => {
    expect(await against([Buffer.from([0x52, 0, 0, 0, 1])])).toMatch(/not a PostgreSQL message/);
    expect(await against([Buffer.from([0x52, 0x7f, 0xff, 0xff, 0xff])])).toMatch(/not a PostgreSQL message/);
    expect(await against([message('E', Buffer.from('SFATAL\0C28P01\0Mno such user\0\0'))])).toBe('no such user');
  });
  it("SCRAM: another answer than expected, a nonce that isn't ours, too many rounds, and no proof that it knows the password", async () => {
    const S = R(10, Buffer.from('SCRAM-SHA-256\0\0'));
    expect(await against([S, R(0)])).toMatch(/unexpected answer/);
    expect(await against([S, message('E', Buffer.from('SFATAL\0Mstop\0\0'))])).toBe('stop');
    expect(
      await against([S, R(11, Buffer.from(`r=somebody-else,s=${Buffer.from('salt').toString('base64')},i=4096`))]),
    ).toMatch(/unexpected answer/);
    /** The whole exchange, as a server would do it; `how` spoils one part. */
    const scram = async (how: { rounds?: number; knows?: string }) => {
      const [ours, theirs] = duplexPair();
      const signing = postgresSignIn(
        ours,
        'db.corp',
        { tls: 'off' },
        { user: 'manager', password: PASSWORD, database: 'shop' },
      ).then(
        () => 'signed in',
        (e: Error) => e.message,
      );
      const start = async () => {
        for (;;) {
          const b = theirs.read() as Buffer | null;
          if (b) return b;
          await new Promise((r) => theirs.once('readable', r));
        }
      };
      await start();
      theirs.write(S);
      const first = (await takeMessage(theirs)).body.toString().split('n,,')[1]!;
      const nonce = first.split('r=')[1]!;
      const salt = randomBytes(16);
      const rounds = how.rounds ?? 4096;
      const challenge = `r=${nonce}theirs,s=${salt.toString('base64')},i=${rounds}`;
      theirs.write(R(11, Buffer.from(challenge)));
      if (rounds > 1_000_000 || rounds < 1) return signing;
      const last = (await takeMessage(theirs)).body.toString().replace(/,p=.*$/, '');
      const salted = pbkdf2Sync(how.knows ?? PASSWORD, salt, rounds, 32, 'sha256');
      const mac = (k: Buffer, d: string) => createHmac('sha256', k).update(d).digest();
      theirs.write(
        R(12, Buffer.from(`v=${mac(mac(salted, 'Server Key'), `${first},${challenge},${last}`).toString('base64')}`)),
      );
      theirs.write(R(0));
      return signing;
    };
    expect(await scram({})).toBe('signed in');
    expect(await scram({ knows: 'another' })).toMatch(/could not prove/);
    expect(await scram({ rounds: 2_000_000_000 })).toMatch(/unexpected answer/);
    expect(await scram({ rounds: 0 })).toMatch(/unexpected answer/);
  });
  it("a temporary user is only made on a connection that worked, and names can't end a statement", async () => {
    const [ours, theirs] = duplexPair();
    theirs.on('data', () => theirs.write(R(3)));
    const users = new TemporaryUsers({
      open: () => Promise.resolve(ours),
      host: 'db.corp',
      settings,
      password: PASSWORD,
    });
    await expect(users.create('alice@x.test', 'shop')).rejects.toThrow(/unsafe way/);
    expect(ours.destroyed).toBe(true);
    expect(() => literal('a\0b')).toThrow(/zero byte/);
    const tap = new MessageTap(
      () => 0,
      () => undefined,
    );
    const e = new Promise<Error>((r) => {
      tap.on('error', r);
    });
    tap.write(Buffer.from([0x51, 0, 0, 0, 1]));
    expect((await e).message).toMatch(/not a PostgreSQL message/);
  });
});

describe("a MySQL server that isn't what it should be", () => {
  const nonce = randomBytes(20);
  const hello = (over: Partial<Parameters<typeof greet>[0]> = {}) =>
    greet({ version: '8.4.0', thread: 7, flags: 0xffffffff & ~FLAG.SSL, charset: 45, nonce, ...over });
  const again = (seq: number, plugin: string, n = nonce) =>
    packet(seq, Buffer.concat([Buffer.from([0xfe]), Buffer.from(`${plugin}\0`), n, Buffer.from([0])]));
  const against = async (first: Buffer, answers: Buffer[] = [], tls: 'off' | 'require' = 'off') => {
    const [ours, theirs] = duplexPair();
    const got = listen(theirs);
    const list = [...answers];
    theirs.on('data', () => {
      const a = list.shift();
      if (a) theirs.write(a);
    });
    theirs.write(first);
    const e = await mysqlSignIn(ours, 'db.corp', { tls }, { user: 'manager', password: PASSWORD }).then(
      () => new Error('signed in'),
      (x: Error) => x,
    );
    expect(got().includes(PASSWORD)).toBe(false);
    return e.message;
  };
  it('refuses, speaks another protocol, or has no TLS where it is required', async () => {
    expect(await against(errorPacket(0, 1129, 'HY000', 'Host is blocked'))).toBe('Host is blocked');
    expect(await against(packet(0, Buffer.from([9, 0])))).toMatch(/not a MySQL server/);
    expect(await against(packet(0, Buffer.from([10, 0x38])))).toMatch(/not a MySQL message/);
    expect(await against(hello(), [], 'require')).toMatch(/offers no TLS/);
  });
  it("asks for the password in the clear, in an unknown way, or out of turn: it doesn't get it", async () => {
    expect(await against(hello(), [again(2, 'mysql_clear_password')])).toMatch(
      /does not support \(mysql_clear_password\)/,
    );
    expect(await against(hello(), [again(2, 'caching_sha2_password', Buffer.alloc(3))])).toMatch(/does not support/);
    expect(await against(hello(), [packet(2, Buffer.from([1, 9]))])).toMatch(/unexpected answer/);
    expect(await against(hello(), [packet(2, Buffer.from([0x42]))])).toMatch(/unexpected answer/);
    expect(await against(hello(), [errorPacket(2, 1045, '28000', 'Access denied')])).toBe('Access denied');
    // The good way: accepted with an answer to its question.
    const [ours, theirs] = duplexPair();
    theirs.once('data', () => theirs.write(okPacket(2)));
    theirs.write(hello());
    expect(
      (await mysqlSignIn(ours, 'db.corp', { tls: 'off' }, { user: 'm', password: PASSWORD })).greeting.thread,
    ).toBe(7);
  });
  it('asks for the old way with SHA-1, first or later: refused, and nothing made with it is sent', async () => {
    expect(await against(hello(), [again(2, 'mysql_native_password')])).toMatch(
      /does not support \(mysql_native_password\): the account must use caching_sha2_password/,
    );
    expect(await against(hello({ version: '11.4.14-MariaDB' }), [again(2, 'mysql_native_password')])).toMatch(
      /the account must use ed25519/,
    );
    for (const odd of ['constructor', '__proto__', 'toString', ''])
      expect(await against(hello(), [again(2, odd)]), odd).toMatch(/does not support/);
    // A server that likes it best gets the newer way first.
    const old = hello();
    const at = old.indexOf('caching_sha2_password');
    const likesOld = packet(0, Buffer.concat([old.subarray(4, at), Buffer.from('mysql_native_password\0')]));
    const [ours, theirs] = duplexPair();
    const got = listen(theirs);
    theirs.once('data', () => theirs.write(okPacket(2)));
    theirs.write(likesOld);
    await mysqlSignIn(ours, 'db.corp', { tls: 'off' }, { user: 'm', password: PASSWORD });
    expect(got().includes('caching_sha2_password')).toBe(true);
    expect(got().includes('native')).toBe(false);
  });
  it("MariaDB's ed25519: a signature over its question, never the password; a password of another length is explained", async () => {
    const question = randomBytes(32);
    const password = randomBytes(24).toString('base64url');
    const go = async (pw: string, q = question) => {
      const [ours, theirs] = duplexPair();
      const sent: Buffer[] = [];
      theirs.on('data', (d: Buffer) => {
        sent.push(d);
        theirs.write(sent.length === 1 ? again(2, 'client_ed25519', q) : okPacket(4));
      });
      theirs.write(hello({ version: '11.4.14-MariaDB' }));
      const e = await mysqlSignIn(ours, 'db.corp', { tls: 'off' }, { user: 'm', password: pw }).then(
        () => undefined,
        (x: Error) => x.message,
      );
      return { sent, e };
    };
    const ok = await go(password);
    expect(ok.e).toBeUndefined();
    expect(Buffer.concat(ok.sent).includes(password)).toBe(false);
    const key = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(password)]);
    const pub = createPublicKey({ key, format: 'der', type: 'pkcs8' } as never);
    expect(verify(null, question, pub, ok.sent[1]!.subarray(4))).toBe(true);
    expect(verify(null, randomBytes(32), pub, ok.sent[1]!.subarray(4))).toBe(false);
    for (const pw of ['short', `${password}x`, 'é'.repeat(32)])
      expect((await go(pw)).e, pw).toMatch(/must be exactly 32 characters/);
    expect((await go(password, randomBytes(8))).e).toMatch(/does not support/);
  });
  it('messages longer than allowed, or shorter than they say', async () => {
    const [a, b] = duplexPair();
    b.write(packet(0, Buffer.alloc(500)));
    await expect(takePacket(a, 100)).rejects.toThrow(/too long/);
    const [c, d] = duplexPair();
    d.write(Buffer.from([50, 0, 0, 0, 1]));
    d.end();
    await expect(takePacket(c)).rejects.toThrow(/connection ended/);
    expect(() => new Fields(Buffer.from([1])).int(4)).toThrow(/not a MySQL message/);
    expect(() => new Fields(Buffer.from([0xfe, 1])).size()).toThrow(/not a MySQL message/);
    expect(() => readGreeting(Buffer.from([11]))).toThrow(/not a MySQL server/);
  });
  it('programs that are too old, or want TLS inside the tunnel', () => {
    const say = (flags: number) => {
      const b = Buffer.alloc(40);
      b.writeUInt32LE(flags >>> 0);
      return b;
    };
    expect(() => readHello(say(0))).toThrow(/too old/);
    expect(() => readHello(say(FLAG.PROTOCOL_41 | FLAG.SSL))).toThrow(/no TLS here/);
  });
  it("a user that can't be given its role is removed again", async () => {
    const [ours, theirs] = duplexPair();
    const said: string[] = [];
    const server = (async () => {
      theirs.write(hello());
      await takePacket(theirs);
      theirs.write(okPacket(2));
      for (;;) {
        const m = await takePacket(theirs);
        const sql = m.body.toString('utf8', 1);
        said.push(sql);
        if (m.body[0] !== 3) return;
        theirs.write(
          /^GRANT/.test(sql)
            ? errorPacket(1, 1410, '42000', 'not allowed')
            : /^SELECT User/.test(sql)
              ? errorPacket(1, 1142, '42000', 'no')
              : okPacket(1),
        );
      }
    })().catch(() => undefined);
    const users = new MysqlUsers({ open: () => Promise.resolve(ours), host: 'db.corp', settings, password: PASSWORD });
    await expect(users.create('alice@x.test', () => Promise.resolve('never'))).rejects.toThrow('not allowed');
    await server;
    const made = /^CREATE USER ('dnb_tmp_[^']+'@'%')/.exec(said.find((s) => s.startsWith('CREATE USER'))!)![1]!;
    expect(said.at(-1)).toBe(`DROP USER IF EXISTS ${made}`);
    expect(ours.destroyed).toBe(true);
    await expect(
      new MysqlUsers({
        open: () => {
          const [x, y] = duplexPair();
          void (async () => {
            y.write(hello());
            await takePacket(y);
            y.write(okPacket(2));
            await takePacket(y);
            y.write(okPacket(1));
          })();
          return Promise.resolve(x);
        },
        host: 'db.corp',
        settings,
        password: PASSWORD,
      }).remove('a\0b'),
    ).rejects.toThrow(/zero byte/);
  });
});
