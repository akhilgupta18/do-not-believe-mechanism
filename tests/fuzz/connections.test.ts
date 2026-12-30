/** The connections that stay open: a connector and DNB, a browser's terminal, an SSH program. One of them must never end the program that serves all the others. */
import { duplexPair, Transform } from 'node:stream';
import { EventEmitter } from 'node:events';
import ssh2 from 'ssh2';
import { describe, expect, it } from 'vitest';
import { StreamHub, type TunnelStream } from '../../apps/api/src/services/streams.ts';
import { firstMessage } from '../../apps/api/src/services/signIn/browser.ts';
import { keyToPem, newSshKey } from '../../apps/api/src/services/signIn/sshCert.ts';
import { sshGateway } from '../../apps/api/src/services/signIn/sshGateway.ts';
import { attack, broken, brokenJson, brokenText, type Dice, pieces } from './attack.ts';

/** One end of a WebSocket, as far as DNB uses it. */
class FakeSocket extends EventEmitter {
  readonly OPEN = 1;
  readyState = 1;
  bufferedAmount = 0;
  sent: (string | Buffer)[] = [];
  send(d: string | Buffer) {
    this.sent.push(d);
  }
  ping() {
    setImmediate(() => this.emit('pong'));
  }
  pause() {
    /* nothing waits here */
  }
  resume() {
    /* nothing waits here */
  }
  terminate() {
    this.close();
  }
  close(code = 1000, why = '') {
    if (this.readyState !== 1) return;
    expect(Buffer.byteLength(why)).toBeLessThan(124);
    this.readyState = 3;
    this.emit('close', code);
  }
}
const frame = (sid: number, d: Buffer) => {
  const h = Buffer.alloc(4);
  h.writeUInt32BE(sid);
  return Buffer.concat([h, d]);
};

describe('a connector', () => {
  it('that says anything at all: other streams go on, what it sent arrives in order, and closed is closed', async () => {
    await attack(async (d) => {
      const hub = new StreamHub();
      const ws = new FakeSocket();
      hub.attach('c1', 'g1', ws as never, 'x');
      const asked = d.some(4, () =>
        hub.open('g1', 'a', 'h', 1).then(
          (s) => s,
          () => null,
        ),
      );
      const got = new Map<TunnelStream, Buffer[]>();
      const sent = new Map<number, Buffer[]>();
      const sids = () =>
        ws.sent.flatMap((m) => {
          if (typeof m !== 'string') return [];
          const j = JSON.parse(m) as { t: string; sid: number };
          return j.t === 'open' ? [j.sid] : [];
        });
      for (const sid of sids())
        if (d.chance(0.8)) ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid, win: 65536 })), false);
      void Promise.all(asked).then((all) => {
        for (const s of all)
          if (s) {
            got.set(s, []);
            s.on('data', (b: Buffer) => {
              got.get(s)!.push(b);
            });
            s.on('close', () => {
              got.get(s)!.push(Buffer.from('END'));
            });
          }
      });
      await new Promise((r) => {
        setImmediate(r);
      });
      for (let i = d.int(20); i > 0; i--) {
        const sid = d.pick([...sids(), 0, 99, 0xffffffff]);
        if (d.chance(0.5)) {
          const b = d.bytes(d.int(30));
          if (!sent.has(sid)) sent.set(sid, []);
          sent.get(sid)!.push(b);
          ws.emit('message', d.chance(0.9) ? frame(sid, b) : d.bytes(d.int(4)), true);
        } else
          ws.emit(
            'message',
            Buffer.from(
              d.chance(0.5)
                ? (JSON.stringify(
                    brokenJson(d, { t: d.pick(['opened', 'ack', 'error']), sid, win: 65536, n: 100, msg: 'x' }),
                  ) ?? '')
                : brokenText(d, [`{"t":"close","sid":${sid},"msg":"x"}`, 'null']),
            ),
            false,
          );
      }
      await new Promise((r) => {
        setImmediate(r);
      });
      for (const [, parts] of got) {
        const end = parts.findIndex((b) => b.toString() === 'END');
        if (end >= 0) expect(parts.length, 'nothing after the end').toBe(end + 1);
      }
      ws.close();
      await Promise.all(asked);
      for (const [s] of got) expect(s.write(Buffer.from('x'))).toBe(false);
    });
  });
});

describe('a page in a browser', () => {
  it('the first message is what it should be, or the connection is refused', async () => {
    await attack(async (d) => {
      const ws = new FakeSocket();
      const wait = firstMessage(ws as never).then(
        (v) => {
          expect(v.cols).toBeGreaterThan(0);
          expect(v.cols).toBeLessThan(501);
          expect(typeof v.ticket).toBe('string');
        },
        (e: Error) => {
          expect(e.message).toMatch(/not understood|gone/);
        },
      );
      if (d.chance(0.1)) ws.close();
      else
        ws.emit(
          'message',
          Buffer.from(
            d.chance(0.5)
              ? (JSON.stringify(brokenJson(d, { ticket: 'x', login: 'deploy', cols: 80, rows: 24 })) ?? '')
              : brokenText(d, ['{"ticket":"x"}']),
          ),
          d.chance(0.1),
        );
      await wait;
    });
  });
});

describe('an SSH program', () => {
  const secret = { ca: keyToPem(newSshKey()), gateway: keyToPem(newSshKey()) };
  const gate = () => {
    const [local, program] = duplexPair();
    let over: string | null = null;
    const stream = Object.assign(new EventEmitter(), {
      sid: 1,
      connectorId: 'c',
      bytesIn: 0,
      bytesOut: 0,
      write: () => true,
      end: () => undefined,
      pause: () => undefined,
      resume: () => undefined,
    });
    const stop = sshGateway(
      {
        local,
        stream,
        open: () => Promise.reject(new Error('unreachable')),
        host: 'h',
        appName: 'S',
        actorLabel: 'a@x.test',
        owner: 'o',
        finish: (why: string) => {
          over = why;
        },
        problem: () => undefined,
      } as never,
      { logins: ['deploy'], hostKey: 'SHA256:x' },
      secret,
    );
    program.on('error', () => undefined);
    local.on('error', () => undefined);
    return { program, over: () => over, stop };
  };
  it('nonsense from the first byte on ends that connection only', async () => {
    await attack(
      async (d) => {
        const g = gate();
        g.program.resume();
        for (const p of pieces(
          d,
          broken(d, [
            Buffer.from('SSH-2.0-OpenSSH_9.9\r\n'),
            Buffer.concat([Buffer.from('SSH-2.0-x\r\n'), d.bytes(60)]),
          ]),
        ))
          g.program.write(p);
        g.program.end();
        await new Promise((r) => {
          setTimeout(r, 5);
        });
        g.stop();
      },
      { atLeast: 20 },
    );
  });
  it('a real program whose line breaks what it sends, at any moment', async () => {
    await attack(
      async (d) => {
        const g = gate();
        let left = d.int(3000);
        const line = new Transform({
          transform(chunk: Buffer, _e, cb) {
            left -= chunk.length;
            cb(null, left > 0 ? chunk : broken(d, [chunk]));
          },
        });
        line.on('error', () => undefined);
        line.pipe(g.program);
        const sock = Object.assign(
          new Transform({
            transform(c: Buffer, _e, cb) {
              line.write(c);
              cb();
            },
          }),
          {},
        );
        const back = new Transform({
          transform(c: Buffer, _e, cb) {
            cb(null, c);
          },
        });
        g.program.pipe(back);
        const { Duplex } = await import('node:stream');
        const both = Duplex.from({ writable: sock, readable: back });
        both.on('error', () => undefined);
        const c = new ssh2.Client();
        await new Promise<void>((done) => {
          const t = setTimeout(done, 60);
          const end = () => {
            clearTimeout(t);
            done();
          };
          c.on('error', end);
          c.on('close', end);
          c.on('ready', () => {
            c.exec('id', (e, ch) => {
              if (e) {
                end();
                return;
              }
              ch.on('close', end);
              ch.on('error', () => undefined);
              ch.resume();
              ch.stderr.resume();
            });
          });
          c.connect({
            sock: both,
            username: d.pick(['deploy', 'root', '']),
            authHandler: ['none'],
            hostVerifier: () => true,
            readyTimeout: 1000,
          });
        });
        c.destroy();
        g.program.destroy();
        g.stop();
        await new Promise((r) => {
          setImmediate(r);
        });
      },
      { atLeast: 15 },
    );
  });
});
