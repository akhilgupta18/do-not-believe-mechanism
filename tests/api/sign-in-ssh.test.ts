import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { userInfo } from 'node:os';
import { join } from 'node:path';
import ssh2 from 'ssh2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { howToSignIn } from '../../apps/cli/src/client.ts';
import { sweepRecordings } from '../../apps/api/src/services/signIn/recorder.ts';
import { watching } from '../../apps/api/src/services/signIn/watch.ts';
import { browserTicket, openPage } from '../helpers/browserConsole.ts';
import { Client } from '../helpers/harness.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';
import { tempDir } from '../helpers/tmp.ts';

/** DNB signs in to a real sshd with a certificate, for a person who uses the real ssh program and has no key. */
const SSHD = '/usr/sbin/sshd';
const me = userInfo().username;
let b: TcpBench;
let sshd: ChildProcess | undefined;
let dir = '';
let port = 0;
let appId = '';
let hostKey = '';
let log = '';

const freePort = () =>
  new Promise<number>((r) => {
    const s = createServer();
    s.listen(0, '127.0.0.1', () => {
      const p = (s.address() as AddressInfo).port;
      s.close(() => r(p));
    });
  });
function ssh(
  localPort: number,
  args: string[],
  o: { input?: string; login?: string; tty?: boolean; before?: string[]; say?: [RegExp, string][] } = {},
): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve) => {
    const p = spawn('ssh', [
      '-F',
      'none',
      '-p',
      String(localPort),
      '-o',
      'StrictHostKeyChecking=no',
      '-o',
      `UserKnownHostsFile=${dir}/known`,
      '-o',
      'IdentityFile=none',
      '-o',
      'IdentityAgent=none',
      '-o',
      'BatchMode=yes',
      ...(o.tty ? ['-tt'] : []),
      ...(o.before ?? []),
      `${o.login ?? me}@127.0.0.1`,
      ...args,
    ]);
    let out = '';
    let err = '';
    const say = [...(o.say ?? [])];
    p.stdout.on('data', (d) => {
      out += d;
      if (say[0]?.[0].test(out)) p.stdin.write(say.shift()![1]);
    });
    p.stderr.on('data', (d) => {
      err += d;
    });
    p.on('close', (code) => resolve({ code, out, err }));
    p.stdin.on('error', () => undefined);
    if (!o.say) p.stdin.end(o.input ?? '');
  });
}
const lastRecording = async () => (await b.admin.get(`/api/recordings?appId=${appId}`)).body.items[0];
const eventsOf = async (id: string) =>
  (await b.admin.get(`/api/recordings/${id}`)).body.events as {
    k: string;
    d?: string;
    command?: string;
    code?: number;
    of?: string;
  }[];
const ended = async () => {
  await expect.poll(async () => (await lastRecording())?.ended_at, { timeout: 10_000 }).toBeTruthy();
  return lastRecording();
};
const text = (e: { k: string; d?: string }[], k: string) =>
  e
    .filter((x) => x.k === k)
    .map((x) => x.d)
    .join('');

describe.skipIf(!existsSync(SSHD))('DNB signs in to SSH servers', () => {
  beforeAll(async () => {
    b = await tcpBench();
    dir = tempDir('dnb-sshd-');
    port = await freePort();
    execFileSync('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-f', join(dir, 'host')]);
    hostKey = execFileSync('ssh-keygen', ['-l', '-f', join(dir, 'host.pub')], { encoding: 'utf8' }).split(' ')[1]!;
    appId = await b.addApp({ alias: 'shell', appType: 'ssh', port });
    const saved = await b.admin.put(`/api/apps/${appId}/sign-in`, {
      kind: 'ssh',
      logins: [me, 'nosuchlogin'],
      hostKey,
    });
    expect(saved.status, saved.text).toBe(200);
    expect(saved.body.caKey).toMatch(/^ssh-ed25519 \S+ dnb-shell$/);
    writeFileSync(join(dir, 'ca.pub'), `${saved.body.caKey}\n`);
    writeFileSync(
      join(dir, 'config'),
      [
        `Port ${port}`,
        'ListenAddress 127.0.0.1',
        `HostKey ${dir}/host`,
        `TrustedUserCAKeys ${dir}/ca.pub`,
        'AuthorizedKeysFile none',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'UsePAM no',
        'PidFile none',
        'StrictModes no',
        'LogLevel VERBOSE',
        'PerSourcePenalties no',
        'Subsystem sftp internal-sftp',
        '',
      ].join('\n'),
    );
    // Older sshd versions don't know PerSourcePenalties.
    try {
      execFileSync(SSHD, ['-t', '-f', join(dir, 'config')], { stdio: 'pipe' });
    } catch {
      writeFileSync(
        join(dir, 'config'),
        readFileSync(join(dir, 'config'), 'utf8').replace('PerSourcePenalties no\n', ''),
      );
    }
    sshd = spawn(SSHD, ['-D', '-e', '-f', join(dir, 'config')], { stdio: ['ignore', 'ignore', 'pipe'] });
    sshd.stderr!.on('data', (d) => {
      log += d;
    });
    for (let i = 0; i < 100 && !log.includes('listening'); i++) await new Promise((r) => setTimeout(r, 50));
  });
  afterAll(async () => {
    sshd?.kill();
    await b?.close();
  });

  it("a command: no key, the right exit code, the name in the server's log, and everything recorded", async () => {
    const { port: p, info } = await b.open(appId);
    expect(info.signIn).toEqual({ kind: 'ssh', recorded: true, watched: false, logins: [me, 'nosuchlogin'] });
    expect(howToSignIn(info, 2222).join('\n')).toMatch(
      new RegExp(`ssh -p 2222 -o HostKeyAlias=dnb-shell ${me}@127.0.0.1[^]*nosuchlogin[^]*recorded`),
    );
    const r = await ssh(p, ['cat; echo to-stderr >&2; exit 7'], { input: 'typed-input' });
    expect(r).toMatchObject({ code: 7, out: 'typed-input' });
    expect(r.err).toContain('to-stderr');
    expect(r.err).toContain('is recorded');
    const rec = await ended();
    expect(rec).toMatchObject({
      kind: 'ssh',
      login: me,
      actor_label: expect.stringMatching(/^alice@/),
      incomplete: false,
    });
    expect(log).toMatch(new RegExp(`Accepted publickey for ${me} .*ID dnb:alice@[^ ]*:${rec.id}`));
    const e = await eventsOf(rec.id);
    expect(e.find((x) => x.k === 'start')!.command).toContain('exit 7');
    expect([text(e, 'in'), text(e, 'out'), text(e, 'err').trim()]).toEqual(['typed-input', 'typed-input', 'to-stderr']);
    expect(e.find((x) => x.k === 'exit')!.code).toBe(7);
    // What is stored is encrypted, the audit log knows how much there is, and who looked at it.
    const chunk = await b.h.db.one<{ data: Uint8Array }>(
      `SELECT data FROM session_recording_chunks WHERE recording_id = $1`,
      [rec.id],
    );
    expect(Buffer.from(chunk!.data).includes('typed-input')).toBe(false);
    const audit = await b.h.db.query<{ action: string; details: { recordingId?: string; sha256?: string } }>(
      `SELECT action, details FROM audit_events WHERE action IN ('session.recorded', 'recording.viewed') ORDER BY seq DESC LIMIT 2`,
    );
    expect(audit.map((x) => x.action).sort((x, y) => x.localeCompare(y))).toEqual([
      'recording.viewed',
      'session.recorded',
    ]);
    expect(audit.find((x) => x.action === 'session.recorded')!.details).toMatchObject({
      recordingId: rec.id,
      sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
    });
  });

  it('a terminal: what it showed is recorded, what was typed unseen is not', async () => {
    const { port: p } = await b.open(appId);
    // As a person does: each line once the terminal asks for it.
    const r = await ssh(p, ['stty -echo; echo ready-$((40+2)); read secret; echo got-${#secret}; exit 3'], {
      tty: true,
      say: [[/ready-42/, 'hunter2-secret\n']],
    });
    expect(r.out).toContain('got-14');
    expect(r.out).not.toContain('hunter2');
    expect(r.code).toBe(3);
    const e = await eventsOf((await ended()).id);
    expect(text(e, 'out')).toContain('got-14');
    expect(JSON.stringify(e)).not.toContain('hunter2');
    const shell = await ssh(p, [], { tty: true, say: [[/[$#%>] ?$|\$/, 'exit 4\n']] });
    expect(shell.code).toBe(4);
  });

  it('a terminal asked for once the command runs is refused, and its input stays in the recording', async () => {
    const { port: p } = await b.open(appId);
    const c = new ssh2.Client();
    await new Promise<void>((r, f) => {
      c.on('ready', () => r())
        .on('error', f)
        .connect({ host: '127.0.0.1', port: p, username: me, authHandler: ['none'] });
    });
    const out = await new Promise<string>((r, f) => {
      c.exec('cat; if [ -t 0 ]; then echo TTY; else echo NOTTY; fi', (e, ch) => {
        if (e) {
          f(e);
          return;
        }
        let o = '';
        ch.on('data', (d: Buffer) => void (o += d.toString()));
        ch.on('close', () => r(o));
        // Not in the library's own functions: asked for on the wire.
        const wire = c as unknown as { _protocol: { pty: (...x: unknown[]) => void } };
        wire._protocol.pty(
          (ch as unknown as { outgoing: { id: number } }).outgoing.id,
          24,
          80,
          480,
          640,
          'xterm',
          null,
          false,
        );
        setTimeout(() => ch.end('typed-late\n'), 300);
      });
    });
    c.end();
    expect(out).toContain('NOTTY');
    expect(text(await eventsOf((await ended()).id), 'in')).toContain('typed-late');
  }, 30_000);

  it('the exit code of quick commands always arrives, many at once', async () => {
    const { port: p } = await b.open(appId);
    for (let i = 0; i < 6; i++)
      expect(
        await Promise.all(
          [3, 4, 5, 6].map((c) => ssh(p, [`echo x; exit ${c}`], { tty: c % 2 === 0 }).then((r) => r.code)),
        ),
      ).toEqual([3, 4, 5, 6]);
  }, 60_000);

  it('one connection for many commands, as Ansible does: 40 one after the other; too many at once are refused, and then it goes on', async () => {
    const { port: p } = await b.open(appId);
    const c = new ssh2.Client();
    await new Promise<void>((r, f) => {
      c.on('ready', () => r())
        .on('error', f)
        .connect({ host: '127.0.0.1', port: p, username: me, authHandler: ['none'] });
    });
    const run = (cmd: string) =>
      new Promise<number>((r, f) => {
        c.exec(cmd, (e, ch) => {
          if (e) {
            f(e);
            return;
          }
          ch.resume();
          ch.stderr.resume();
          let code = -1;
          ch.on('exit', (x: number) => {
            code = x;
          });
          ch.on('close', () => r(code));
        });
      });
    for (let i = 0; i < 40; i++) expect(await run(`exit ${i}`), `command ${i}`).toBe(i);
    const many = await Promise.allSettled(Array.from({ length: 34 }, () => run('sleep 2')));
    expect(many.filter((x) => x.status === 'rejected').length).toBeGreaterThanOrEqual(2);
    expect(await run('exit 5')).toBe(5);
    c.end();
  }, 60_000);

  it('files: SFTP and large copies arrive whole; a cut recording says so', async () => {
    const { port: p } = await b.open(appId);
    const size = 3 * 1024 * 1024;
    writeFileSync(join(dir, 'up'), Buffer.alloc(size, 65));
    const r = await new Promise<number | null>((done) => {
      const s = spawn('sftp', [
        '-F',
        'none',
        '-P',
        String(p),
        '-o',
        'StrictHostKeyChecking=no',
        '-o',
        `UserKnownHostsFile=${dir}/known`,
        '-b',
        '-',
        `${me}@127.0.0.1`,
      ]);
      s.on('close', done);
      s.stdin.end(`put ${dir}/up ${dir}/down\n`);
    });
    expect(r).toBe(0);
    expect(readFileSync(join(dir, 'down')).length).toBe(size);
    expect((await ended()).incomplete).toBe(false);
    const big = await ssh(p, [`head -c ${size} /dev/zero | tr '\\0' x`]);
    expect(big.out.length).toBe(size);
    await expect
      .poll(
        async () => {
          const x = await lastRecording();
          return !!x.ended_at && x.incomplete;
        },
        { timeout: 8000 },
      )
      .toBe(true);
    expect((await eventsOf((await lastRecording()).id)).some((x) => x.k === 'cut' && x.of === 'out')).toBe(true);
  }, 60_000);

  it('no way past the one server: port forwarding and other logins are refused, with words the person understands', async () => {
    const { port: p } = await b.open(appId);
    const local = await freePort();
    const tunnel = ssh(p, ['sleep 3'], { before: ['-L', `${local}:127.0.0.1:${port}`] });
    await new Promise((r) => setTimeout(r, 1500));
    const got = await new Promise<string>((done) => {
      const s = spawn('ssh-keyscan', ['-T', '1', '-p', String(local), '127.0.0.1']);
      let o = '';
      s.stdout.on('data', (d) => {
        o += d;
      });
      s.on('close', () => done(o));
    });
    expect(got).toBe('');
    expect((await tunnel).err).toMatch(/open failed/);
    const other = await ssh(p, ['id'], { login: 'root' });
    expect(other.code).toBe(255);
    expect(other.err).toContain(`You can sign in here as: ${me}`);
    const missing = await ssh(p, ['id'], { login: 'nosuchlogin' });
    expect(missing.code).toBe(255);
    expect(missing.err).toContain('Tell your administrator');
    // The person hears it first, the entry follows.
    const why = async () =>
      (
        await b.h.db.one<{ reason: string }>(
          `SELECT reason FROM audit_events WHERE action = 'app.sign_in_failed' ORDER BY seq DESC LIMIT 1`,
        )
      )?.reason;
    await expect.poll(why, { timeout: 5000 }).toContain('TrustedUserCAKeys');
  });

  it('the test button, reading the host key, and a server that shows another one', async () => {
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/host-key`)).body).toEqual({ hostKey });
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({
      ok: false,
      message: expect.stringContaining('nosuchlogin'),
    });
    const ca = (await b.admin.get(`/api/apps/${appId}/sign-in`)).body.caKey;
    const saved = await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: [me], hostKey });
    expect(saved.body.caKey).toBe(ca); // the servers trust it already
    expect((await b.admin.post(`/api/apps/${appId}/sign-in/test`)).body).toMatchObject({ ok: true });
    await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: [me], hostKey: `SHA256:${'A'.repeat(43)}` });
    const r = await ssh((await b.open(appId)).port, ['id']);
    expect(r.code).toBe(255);
    expect(r.err).toContain('identity changed');
    expect(r.out).toBe('');
    await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: [me], hostKey });
  });

  it('access that ends closes the terminal, and the recording is complete up to then', async () => {
    const { port: p, sessionId } = await b.open(appId);
    const running = ssh(p, ['echo begun; sleep 60']);
    await expect
      .poll(async () => {
        const x = await lastRecording();
        return x.ended_at === null;
      })
      .toBe(true);
    await new Promise((r) => setTimeout(r, 800));
    await b.admin.post(`/api/sessions/${sessionId}/terminate`, { reason: 'test' });
    expect((await running).code).toBe(255);
    expect(text(await eventsOf((await ended()).id), 'out')).toContain('begun');
  });

  it('a terminal in the browser: typing, its size, the exit; recorded like any other', async () => {
    const t = await browserTicket(b, appId);
    expect(t.body.launch).toMatchObject({
      kind: 'ssh',
      step: 'browser',
      signIn: { kind: 'ssh', recorded: true, logins: expect.arrayContaining([me]) },
    });
    const p = openPage(b, t.c, { ticket: t.ticket, login: me, cols: 91, rows: 33 });
    await p.until((x) => x.said.some((m) => m.t === 'ready'));
    expect(p.screen).toContain('is recorded');
    p.type('stty size; echo sum-$((40+2))-é\n');
    await p.until((x) => x.screen.includes('33 91') && x.screen.includes('sum-42-é'));
    p.say({ t: 'resize', cols: 120, rows: 40 });
    p.type('sleep 0.3; stty size\n');
    await p.until((x) => x.screen.includes('40 120'));
    p.type('head -c 3000000 /dev/zero | tr "\\0" y; echo; echo all-$((1+1))\n');
    await p.until((x) => x.screen.includes('all-2'), 20_000);
    expect(p.screen.match(/y/g)!.length).toBeGreaterThanOrEqual(3_000_000);
    p.type('exit\n');
    await p.until((x) => x.closed);
    expect(p.said.at(-1)).toEqual({ t: 'end', reason: 'The session has ended.' });
    expect(text(await eventsOf((await ended()).id), 'out')).toContain('sum-42-é');
  }, 60_000);

  it('in the browser only for the sign-in that asked, once, from our own page; access that ends closes it', async () => {
    const t = await browserTicket(b, appId);
    const start = { ticket: t.ticket, login: me };
    for (const origin of ['https://evil.example', null]) {
      const p = openPage(b, t.c, start, origin);
      await p.until((x) => x.closed);
      expect(p.closed!.code).toBe(4403);
    }
    const other = new Client(b.h.app);
    await other.login('alice');
    for (const [c, s] of [
      [new Client(b.h.app), start],
      [other, start],
      [t.c, { ...start, ticket: 'dnbb_wrong' }],
    ] as const) {
      const p = openPage(b, c, s);
      await p.until((x) => x.closed);
      expect(p.closed!.code).toBe(4401);
    }
    const junk = openPage(b, t.c, { hello: 1 });
    await junk.until((x) => x.closed);
    expect(junk.closed!.code).toBe(4403);
    const p = openPage(b, t.c, start);
    await p.until((x) => x.said.some((m) => m.t === 'ready'));
    const again = openPage(b, t.c, start);
    await again.until((x) => x.closed);
    expect(again.closed!.code).toBe(4401);
    await b.admin.post(`/api/sessions/${t.sessionId}/terminate`, { reason: 'test' });
    await p.until((x) => x.closed, 15_000);
    expect(p.said.at(-1)!.reason).toMatch(/access session ended/);
    const wrong = await browserTicket(b, appId);
    const q = openPage(b, wrong.c, { ticket: wrong.ticket, login: 'root' });
    await q.until((x) => x.closed);
    expect(q.screen).toContain('You can sign in here as');
    // Without sign-in by DNB there is nothing to show in a browser.
    const plain = await b.addApp({ alias: 'plain', appType: 'ssh', port });
    expect((await browserTicket(b, plain)).status).toBe(409);
  }, 60_000);

  it("someone watches while it runs, and ends it: the program is cut off and can't come back with the same permission", async () => {
    const { port: p } = await b.open(appId);
    const running = ssh(p, ['echo first; sleep 4; echo second; sleep 60']);
    await expect
      .poll(
        async () => {
          const x = await lastRecording();
          return x.ended_at === null && text(await eventsOf(x.id), 'out').includes('first');
        },
        { timeout: 10_000 },
      )
      .toBe(true);
    const { id } = await lastRecording();
    const start = (await b.admin.get(`/api/recordings/${id}`)).body;
    expect(start.recording.waiting).toBe(false);
    let from = start.upTo as number;
    let seen = '';
    await expect
      .poll(
        async () => {
          const x = (await b.admin.get(`/api/recordings/${id}?from=${from}`)).body;
          from = x.upTo;
          seen += text(x.events, 'out');
          return seen;
        },
        { timeout: 10_000 },
      )
      .toBe('second\n');
    expect(
      (
        await b.h.db.query(
          `SELECT 1 FROM audit_events WHERE action = 'recording.viewed' AND target_id = $1 AND details->>'live' = 'true'`,
          [id],
        )
      ).length,
    ).toBeGreaterThan(0);
    expect((await b.admin.post(`/api/recordings/${id}/watch`)).status).toBe(409); // it didn't wait for anybody
    expect((await b.admin.post(`/api/recordings/${id}/stop`, { reason: 'looks wrong' })).status).toBe(200);
    expect((await running).code).toBe(255);
    const rec = await ended();
    expect(rec.end_reason).toBe('ended by an administrator');
    expect((await ssh(p, ['echo again'])).out).toBe('');
    expect((await b.admin.post(`/api/recordings/${id}/stop`)).status).toBe(409);
  }, 60_000);

  it('somebody has to watch: nothing runs before, it ends when they look away, and nobody watches themselves', async () => {
    expect(
      (
        await b.admin.put(`/api/apps/${appId}/sign-in`, {
          kind: 'ssh',
          logins: [me],
          hostKey,
          record: false,
          watch: true,
        })
      ).status,
    ).toBe(400);
    expect(
      (await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: [me], hostKey, watch: true })).body.watch,
    ).toBe(true);
    const old = { ...watching };
    try {
      const { port: p, info } = await b.open(appId);
      expect(howToSignIn(info, 2222).join(' ')).toContain('when a colleague watches');
      const before = log.length;
      const running = ssh(p, [`touch ${dir}/ran; echo go; sleep 60`]);
      await expect.poll(async () => (await lastRecording())?.waiting, { timeout: 10_000 }).toBe(true);
      const { id } = await lastRecording();
      await new Promise((r) => setTimeout(r, 1500));
      expect(existsSync(join(dir, 'ran'))).toBe(false);
      expect(log.slice(before)).not.toContain('Accepted publickey');
      const alice = new Client(b.h.app);
      await alice.login('alice');
      expect((await alice.post(`/api/recordings/${id}/watch`)).status).toBe(403);
      await b.h.db.query(`UPDATE session_recordings SET actor_id = 'usr_admin' WHERE id = $1`, [id]);
      expect((await b.admin.post(`/api/recordings/${id}/watch`)).body.error.message).toContain('Somebody else');
      await b.h.db.query(`UPDATE session_recordings SET actor_id = 'usr_alice' WHERE id = $1`, [id]);
      expect((await b.admin.post(`/api/recordings/${id}/watch`)).status).toBe(200);
      await expect.poll(async () => text(await eventsOf(id), 'out'), { timeout: 10_000 }).toContain('go');
      watching.awayMs = 1000; // the watcher closes the page
      const r = await running;
      expect(r.code).toBe(255);
      expect(r.err).toContain('Waiting for somebody');
      expect((await ended()).end_reason).toContain('nobody watches');
      expect(
        (
          await b.h.db.query<{ action: string }>(
            `SELECT DISTINCT action FROM audit_events WHERE target_id IN ($1, $2) AND action IN ('session.watched', 'session.waiting_for_watcher')`,
            [id, appId],
          )
        ).length,
      ).toBe(2);
      watching.waitMs = 1000;
      const nobody = await ssh(p, ['echo x']);
      expect([nobody.code, nobody.out]).toEqual([255, '']);
      expect(nobody.err).toContain('Nobody was there');
    } finally {
      Object.assign(watching, old);
      expect((await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: [me], hostKey })).body.watch).toBe(
        true,
      );
      await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: [me], hostKey, watch: false });
    }
  }, 90_000);

  it("a recording that can't be written ends the session", async () => {
    const { port: p } = await b.open(appId);
    await b.h.db.ownerTx((t) =>
      t.exec(`ALTER TABLE session_recording_chunks ADD CONSTRAINT disk_full CHECK (seq < 0) NOT VALID`),
    );
    try {
      const r = await ssh(p, ['echo x; sleep 30']);
      expect([r.code, r.out]).toEqual([255, 'x\n']);
    } finally {
      await b.h.db.ownerTx((t) => t.exec(`ALTER TABLE session_recording_chunks DROP CONSTRAINT disk_full`));
    }
    expect((await ended()).incomplete).toBe(true);
  });

  it('an app that is pointed somewhere else is not opened until its sign-in is saved again', async () => {
    const o = await b.open(appId);
    await b.h.db.query(`UPDATE applications SET internal_host = 'localhost' WHERE id = $1`, [appId]);
    try {
      expect((await ssh(o.port, ['id'])).code).toBe(255);
      expect(o.closed.at(-1)!.reason).toContain('save its sign-in settings again');
      expect((await b.admin.get(`/api/apps/${appId}/sign-in`)).body.needsSaving).toBe(true);
    } finally {
      await b.h.db.query(`UPDATE applications SET internal_host = '127.0.0.1' WHERE id = $1`, [appId]);
    }
  });

  it('who may see and change what', async () => {
    const alice = new Client(b.h.app);
    await alice.login('alice');
    const id = (await lastRecording()).id;
    for (const r of [
      await alice.get('/api/recordings'),
      await alice.get(`/api/recordings/${id}`),
      await alice.put(`/api/apps/${appId}/sign-in`, { kind: 'ssh', logins: ['root'], hostKey }),
      await alice.del(`/api/apps/${appId}/sign-in`),
    ])
      expect(r.status).toBe(403);
    expect(
      (await b.admin.put(`/api/apps/${appId}/sign-in`, { kind: 'postgres', user: 'a', role: 'b', password: 'x' }))
        .status,
    ).toBe(400);
    // DNB itself can't change what is stored; what the owner of the database changes is noticed.
    const stored = (await b.h.db.one<{ id: string }>(
      `SELECT recording_id AS id FROM session_recording_chunks ORDER BY recording_id LIMIT 1`,
    ))!.id; // the newest one has nothing stored: its disk was full
    const change = `UPDATE session_recording_chunks SET data = set_byte(data, 40, (get_byte(data, 40) + 1) % 256) WHERE recording_id = '${stored}'`;
    expect((await b.admin.get(`/api/recordings/${stored}`)).status).toBe(200);
    await expect(b.h.db.query(change)).rejects.toThrow(/permission denied/);
    await b.h.db.ownerTx((t) => t.exec(change));
    expect((await b.admin.get(`/api/recordings/${stored}`)).status).toBe(409);
  });

  it('old recordings are deleted, interrupted ones are closed', async () => {
    const id = (await lastRecording()).id;
    await b.h.db.query(
      `UPDATE session_recordings SET ended_at = NULL, end_reason = NULL, last_at = now() - interval '10 minutes' WHERE id = $1`,
      [id],
    );
    await sweepRecordings(b.h.db, 90);
    expect(await lastRecording()).toMatchObject({ id, end_reason: 'interrupted', incomplete: true });
    await b.h.db.query(`UPDATE session_recordings SET ended_at = now() - interval '91 days'`);
    await sweepRecordings(b.h.db, 0);
    expect(await lastRecording()).toBeTruthy();
    await sweepRecordings(b.h.db, 90);
    expect(await lastRecording()).toBeUndefined();
    expect(await b.h.db.query(`SELECT 1 FROM session_recording_chunks`)).toEqual([]);
  });

  it('without it the server is asked directly again, and nothing is recorded', async () => {
    expect((await b.admin.del(`/api/apps/${appId}/sign-in`)).status).toBe(200);
    const o = await b.open(appId);
    expect(o.info.signIn).toBeUndefined();
    expect((await ssh(o.port, ['id'])).err).toContain('Permission denied');
    expect(await lastRecording()).toBeUndefined();
  });
});
