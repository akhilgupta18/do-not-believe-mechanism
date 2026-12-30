import { createServer, type Server, type Socket } from 'node:net';
import { createServer as createTlsServer } from 'node:tls';

export interface Mail {
  from: string;
  to: string[];
  raw: string;
  subject: string;
  text: string;
  html: string;
}
/** Just enough SMTP to catch messages. `refuse` recipients get 550; `down` answers 421 to everything. */
export class FakeSmtp {
  mails: Mail[] = [];
  refuse = new Set<string>();
  down = false;
  port = 0;
  /** Takes only this token (SASL XOAUTH2). */ token = '';
  signedIn: string[] = [];
  commands: string[] = [];
  private server!: Server;
  async start(tls?: { key: string; cert: string }, port = 0) {
    const on = (s: Socket) => this.session(s);
    this.server = tls ? createTlsServer(tls, on) : createServer(on);
    await new Promise<void>((r) => this.server.listen(port, '127.0.0.1', r));
    this.port = (this.server.address() as { port: number }).port;
    return this;
  }
  stop() {
    return new Promise<void>((r) => this.server.close(() => r()));
  }
  private session(s: Socket) {
    s.on('error', () => undefined);
    let buf = '';
    let data = false;
    let from = '';
    let to: string[] = [];
    const say = (l: string) => s.write(`${l}\r\n`);
    say(this.down ? '421 closed for maintenance' : '220 fake ready');
    s.on('data', (d) => {
      buf += d.toString('utf8');
      for (;;) {
        if (data) {
          const end = buf.indexOf('\r\n.\r\n');
          if (end < 0) return;
          this.mails.push(parse(from, to, buf.slice(0, end)));
          buf = buf.slice(end + 5);
          data = false;
          to = [];
          say('250 queued');
          continue;
        }
        const i = buf.indexOf('\r\n');
        if (i < 0) return;
        const l = buf.slice(0, i);
        buf = buf.slice(i + 2);
        this.commands.push(l);
        const addr = /<([^>]*)>/.exec(l)?.[1] ?? '';
        if (/^(EHLO|HELO)/i.test(l)) say(this.token ? '250-fake\r\n250 AUTH XOAUTH2' : '250 fake');
        else if (this.token && /^AUTH/i.test(l)) {
          const m = /^user=([^\x01]+)\x01auth=Bearer ([^\x01]+)\x01\x01$/.exec(
            Buffer.from(l.split(' ')[2] ?? '', 'base64').toString(),
          );
          if (m?.[2] === this.token) {
            this.signedIn.push(m[1]!);
            say('235 ok');
          } else say('535 5.7.3 Authentication unsuccessful');
        } else if (/^MAIL/i.test(l)) {
          from = addr;
          say('250 ok');
        } else if (/^RCPT/i.test(l)) {
          if (this.refuse.has(addr)) say('550 no such user');
          else {
            to.push(addr);
            say('250 ok');
          }
        } else if (/^DATA/i.test(l)) {
          data = true;
          say('354 go');
        } else if (/^QUIT/i.test(l)) {
          say('221 bye');
          s.end();
        } else say('250 ok');
      }
    });
  }
}

const qp = (s: string) =>
  Buffer.from(
    s.replace(/=\r\n/g, '').replace(/=([0-9A-F]{2})/g, (_m, h: string) => String.fromCharCode(Number.parseInt(h, 16))),
    'latin1',
  ).toString('utf8');
function parse(from: string, to: string[], raw: string): Mail {
  const part = (type: string) => {
    const m = new RegExp(`Content-Type: ${type}[^]*?\\r\\n\\r\\n([^]*?)(?:\\r\\n--|$)`, 'i').exec(raw);
    if (!m) return '';
    return /Content-Transfer-Encoding: base64/i.test(m[0].slice(0, 300))
      ? Buffer.from(m[1]!, 'base64').toString('utf8')
      : /quoted-printable/i.test(m[0].slice(0, 300))
        ? qp(m[1]!)
        : m[1]!;
  };
  const subject = (/^Subject: ([^]*?)\r\n(?![ \t])/m.exec(raw)?.[1] ?? '')
    .replace(/\r\n[ \t]+/g, ' ')
    .replace(/=\?UTF-8\?Q\?(.*?)\?=/gi, (_m, q: string) => qp(q.replace(/_/g, ' ')))
    .replace(/=\?UTF-8\?B\?(.*?)\?=/gi, (_m, b: string) => Buffer.from(b, 'base64').toString('utf8'));
  return { from, to, raw, subject, text: part('text/plain').replace(/\r\n/g, '\n'), html: part('text/html') };
}
