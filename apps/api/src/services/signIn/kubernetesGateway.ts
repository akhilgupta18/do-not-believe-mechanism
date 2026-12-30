import http, { type IncomingHttpHeaders, type IncomingMessage, type OutgoingHttpHeaders } from 'node:http';
import https from 'node:https';
import { pipeline, Transform, type Duplex, type TransformCallback } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import type { TunnelStream } from '../streams.ts';
import { TunnelHttpsAgent, wholeOrError } from '../webStream.ts';
import type { CleanUp, GateContext } from './gateway.ts';
import type { Recorder } from './recorder.ts';
import type { KubernetesSettings } from './settings.ts';
import { COMMAND_BYTES } from './sshGateway.ts';

/**
 * Kubernetes: kubectl talks plain HTTP to DNB (the tunnel is encrypted and knows who they are), and DNB talks to the cluster
 * with a service account that may do one thing: impersonate. So each request reaches the cluster as this person, in the groups
 * the administrator chose, and the cluster's own rules (RBAC) decide.
 *
 * Every request is an event in the audit log. `kubectl exec` and `attach` are recorded like an SSH session. What would lead
 * past DNB is refused: port forwarding, proxying to pods and services, and tokens of service accounts.
 */
/** Not the bare address: the cluster may know it already, with rights of its own. An agent's name is no name of a person. */
export const userInCluster = (label: string, owner = '') => {
  const [, type, id] = owner.split('|');
  return `dnb:${type === 'agent' ? `agent:${id}` : label.replace(/[^\x21-\x7e]|%/gu, (c) => encodeURIComponent(c))}`;
};

export interface Asked {
  verb: string;
  namespace: string;
  resource: string;
  name: string;
  sub: string;
  group: string;
  discovery: boolean;
}
const VERB: Record<string, string> = {
  GET: 'get',
  HEAD: 'get',
  POST: 'create',
  PUT: 'update',
  PATCH: 'patch',
  DELETE: 'delete',
};
/** What the cluster can do, not what is in it: every program asks for this first. */
const isDiscovery = (p: string[]) =>
  ['version', 'healthz', 'livez', 'readyz', 'openapi'].includes(p[0] ?? '') ||
  (p[0] === 'api' && p.length <= 2) ||
  (p[0] === 'apis' && p.length <= 3);
const EXEC_FLAGS = ['stdin', 'stdout', 'stderr', 'tty'];
/**
 * What `exec` and `attach` are asked for. The cluster reads the query with Go, which skips a pair with ";" or a broken "%" and takes
 * "#" as text; DNB reads it with JavaScript, which doesn't. What is recorded must be what runs: so anything they could read
 * differently is refused, and the query is written again from what was understood here. A string: why not.
 */
export function execQuery(path: string): { command: string[]; on: (flag: string) => boolean; path: string } | string {
  const at = path.indexOf('?');
  const query = at < 0 ? '' : path.slice(at + 1);
  const no = "this command can't be read";
  if (/[;#\s]/.test(query) || /%(?![0-9a-f]{2})/i.test(query)) return no;
  const asked = new URLSearchParams(query);
  for (const k of asked.keys()) if (!['container', 'command', ...EXEC_FLAGS].includes(k)) return no;
  // As Kubernetes: the first value counts, and all but "0" and "false" is on.
  const on = (flag: string) => {
    const v = asked.get(flag);
    return v !== null && !/^(0|false)$/i.test(v);
  };
  const out = new URLSearchParams();
  const container = asked.get('container');
  if (container) out.set('container', container);
  for (const f of EXEC_FLAGS) if (on(f)) out.set(f, 'true');
  const command = asked.getAll('command');
  for (const c of command) out.append('command', c);
  return { command, on, path: `${at < 0 ? path : path.slice(0, at)}?${out}` };
}
/** Reads the address as the cluster will; a string: why not. */
export function understand(method: string, url: string): (Asked & { path: string }) | string {
  const at = url.indexOf('?');
  const query = at < 0 ? '' : url.slice(at);
  let parts: string[];
  try {
    parts = (at < 0 ? url : url.slice(0, at)).replace(/^\//, '').replace(/\/$/, '').split('/').map(decodeURIComponent);
  } catch {
    return "this address can't be read";
  }
  if (
    !url.startsWith('/') ||
    parts.some((p) => p === '.' || p === '..' || /[/\\\p{Cc}]/u.test(p)) ||
    (parts.length > 1 && parts.includes(''))
  )
    return "this address can't be read";
  // Written again from what was understood here, so that the cluster can't understand something else.
  const path = `/${parts.map((p) => encodeURIComponent(p).replace(/%3A/g, ':')).join('/')}${query}`;
  const verb = VERB[method];
  if (!verb) return `${method} is not available through DNB`;
  if (!parts[0] || isDiscovery(parts))
    return verb === 'get'
      ? { verb, namespace: '', resource: '', name: '', sub: '', group: '', discovery: true, path }
      : 'this address only answers questions';
  if (parts[0] !== 'api' && parts[0] !== 'apis') return 'this part of the cluster is not available through DNB';
  const group = parts[0] === 'api' ? '' : parts[1]!;
  let rest = parts.slice(parts[0] === 'api' ? 2 : 3);
  let namespace = '';
  if (rest[0] === 'proxy') return 'proxying is not available through DNB';
  if (rest[0] === 'watch') return 'this old way of watching is not available through DNB';
  // As the cluster reads it: a namespace has two parts of its own, everything else is something inside it.
  if (rest[0] === 'namespaces' && rest.length >= 2) {
    namespace = rest[1]!;
    if (rest.length > 2 && !['status', 'finalize'].includes(rest[2]!)) rest = rest.slice(2);
  }
  const [resource = '', name = '', sub = ''] = rest;
  const params = new URLSearchParams(query);
  const reading = verb === 'get' && (/^(1|t|true)$/i.test(params.get('watch') ?? '') ? 'watch' : name ? 'get' : 'list');
  return {
    verb: reading || (verb === 'delete' && !name ? 'deletecollection' : verb),
    namespace,
    resource,
    name,
    sub,
    group,
    discovery: false,
    path,
  };
}
/** Why DNB itself refuses it, whatever the cluster would say. */
export function refusal(a: Asked, allowed: string[]): string | null {
  if (a.discovery) return null;
  if (a.sub === 'portforward')
    return 'port forwarding is not available through DNB: publish the service as an app of its own';
  if (a.sub === 'proxy') return 'proxying is not available through DNB: publish the service as an app of its own';
  if (a.resource === 'serviceaccounts' && a.sub === 'token')
    return 'tokens of service accounts are not available through DNB: they would work without it';
  if (!allowed.length || /^self(subject|user)/.test(a.resource)) return null;
  if (!a.namespace) return `only these namespaces are open to you: ${allowed.join(', ')} (kubectl -n <name>)`;
  if (!allowed.includes(a.namespace))
    return `the namespace ${a.namespace.slice(0, 63)} is not open to you, only: ${allowed.join(', ')}`;
  return a.resource === 'namespaces' && !['get', 'watch'].includes(a.verb)
    ? "namespaces themselves can't be changed here"
    : null;
}

/** Only these go on: nobody can say here who they are, or for whom they ask. */
const PASSED = [
  'accept',
  'accept-encoding',
  'content-type',
  'content-length',
  'content-encoding',
  'user-agent',
  'if-none-match',
  'if-match',
];
const WS_PASSED = ['sec-websocket-key', 'sec-websocket-version', 'user-agent'];
const HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'set-cookie',
]);
const pick = (h: IncomingHttpHeaders, names: string[]): OutgoingHttpHeaders =>
  Object.fromEntries(names.filter((n) => h[n] !== undefined).map((n) => [n, h[n]]));
const status = (code: number, message: string) =>
  JSON.stringify({
    kind: 'Status',
    apiVersion: 'v1',
    metadata: {},
    status: 'Failure',
    message: `dnb: ${message}`,
    reason: code === 403 ? 'Forbidden' : 'BadRequest',
    code,
  });
/**
 * Any page in this person's browser can send requests to their own computer. A program like kubectl does not say it is a
 * browser, sends no Origin, and calls this address by its own name (a page can point a name of its own to 127.0.0.1).
 */
export const fromPage = (h: IncomingHttpHeaders) =>
  h.origin !== undefined ||
  Object.keys(h).some((k) => k.startsWith('sec-fetch-')) ||
  !/^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i.test(h.host ?? '');

export interface AskCluster {
  open: () => Promise<TunnelStream>;
  host: string;
  settings: KubernetesSettings;
  token: string;
  label: string;
  owner?: string;
}
const agentFor = (o: AskCluster) =>
  new TunnelHttpsAgent(o.open, o.settings.serverName ?? o.host, {
    keepAlive: true,
    maxSockets: 1,
    rejectUnauthorized: true,
    ...(o.settings.ca ? { ca: o.settings.ca } : {}),
  });
const identity = (o: AskCluster): OutgoingHttpHeaders => ({
  host: o.settings.serverName ?? o.host,
  authorization: `Bearer ${o.token}`,
  'impersonate-user': userInCluster(o.label, o.owner),
  'impersonate-group': o.settings.groups,
});

/** The test button: may DNB impersonate, and does the cluster show the right certificate? */
export async function tryCluster(o: AskCluster): Promise<string> {
  const agent = agentFor(o);
  try {
    return await new Promise<string>((resolve, reject) => {
      const body = JSON.stringify({
        kind: 'SelfSubjectAccessReview',
        apiVersion: 'authorization.k8s.io/v1',
        spec: {
          resourceAttributes: {
            verb: 'list',
            resource: 'pods',
            ...(o.settings.namespaces[0] ? { namespace: o.settings.namespaces[0] } : {}),
          },
        },
      });
      // nosemgrep: dnb-server-request -- the app's cluster, over the connector's stream: this server connects nowhere itself
      const r = https.request(
        {
          agent,
          method: 'POST',
          path: '/apis/authorization.k8s.io/v1/selfsubjectaccessreviews',
          timeout: 15_000,
          headers: { ...identity(o), 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) },
        },
        (res) => {
          let text = '';
          res.setEncoding('utf8');
          res.on('data', (d: string) => {
            if (text.length < 100_000) text += d;
          });
          res.on('end', () => {
            let m: { message?: string; status?: { allowed?: boolean } | string } = {};
            try {
              m = JSON.parse(text) as typeof m;
            } catch {
              /* said below */
            }
            if (res.statusCode === 401) reject(new Error('the cluster does not accept the token'));
            else if (res.statusCode !== 201)
              reject(new Error(m.message?.slice(0, 300) ?? `the cluster answered with ${res.statusCode}`));
            else
              resolve(
                typeof m.status === 'object' && m.status.allowed
                  ? 'DNB can act for people in this cluster, and these groups may list pods.'
                  : `DNB can act for people in this cluster. These groups may not list pods${o.settings.namespaces[0] ? ` in ${o.settings.namespaces[0]}` : ' everywhere'}: check their rights if they should.`,
              );
          });
        },
      );
      r.on('timeout', () => r.destroy(new Error('the cluster did not answer')));
      r.on('error', reject);
      r.end(body);
    });
  } finally {
    agent.destroy();
  }
}

/** The messages of a WebSocket passing by: which channel each byte belongs to (its first byte says so). */
export class FrameTap extends Transform {
  private head = Buffer.alloc(0);
  private left = 0;
  private mask: Buffer | null = null;
  private at = 0;
  private channel = -1;
  private fresh = false;
  private data = false;
  private readonly seen: (channel: number, d: Buffer) => void;
  private readonly whole: boolean;
  /** `whole`: only whole messages of known kinds; anything else ends the connection. */
  constructor(seen: (channel: number, d: Buffer) => void, whole = false) {
    super();
    this.seen = seen;
    this.whole = whole;
  }
  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback) {
    let p = 0;
    while (p < chunk.length) {
      if (!this.left) {
        this.head = Buffer.concat([this.head, chunk.subarray(p, p + 1)]);
        p++;
        const h = this.head;
        if (h.length < 2) continue;
        const short = h[1]! & 0x7f;
        const more = short === 126 ? 2 : short === 127 ? 8 : 0;
        const need = 2 + more + (h[1]! & 0x80 ? 4 : 0);
        if (h.length < need) continue;
        this.left = more === 2 ? h.readUInt16BE(2) : more === 8 ? Number(h.readBigUInt64BE(2)) : short;
        this.mask = h[1]! & 0x80 ? h.subarray(need - 4) : null;
        this.at = 0;
        const op = h[0]! & 0x0f;
        // Kubernetes takes each frame as a message of its own, also one that goes on with another or is of no known kind. What the
        // person sends must be read here as it is there, so only whole messages pass. kubectl sends nothing else.
        if (this.whole && (h[0]! & 0x70 || ![1, 2, 8, 9, 10].includes(op) || !(h[0]! & 0x80))) {
          cb(new Error('the program sent a message that could not be recorded'));
          return;
        }
        if (op === 1 || op === 2) this.fresh = true; // a new message; 0 goes on with the last one
        this.data = op <= 2;
        this.head = Buffer.alloc(0);
        continue;
      }
      const raw = chunk.subarray(p, p + this.left);
      p += raw.length;
      this.left -= raw.length;
      if (this.data) {
        const { mask, at } = this;
        let d = mask ? Buffer.from(raw.map((x, i) => x ^ mask[(at + i) & 3]!)) : raw;
        this.at += raw.length;
        if (this.fresh) {
          this.channel = d[0]!;
          d = d.subarray(1);
          this.fresh = false;
        }
        if (d.length) this.seen(this.channel, d);
      }
    }
    cb(null, chunk);
  }
}

/** Terminals and commands in a container: 0 input, 1 output, 2 errors, 3 how it ended, 4 the size of the window. */
function tapExec(recorder: Recorder | undefined, terminal: boolean) {
  const words = [0, 1, 2].map(() => new StringDecoder('utf8'));
  const size = [0, 0, 0];
  const cut = [false, false, false];
  let result = '';
  const KIND = ['in', 'out', 'err'] as const;
  /** Each side has its own channels: a program can't write what the container "said". */
  const seen = (channel: number, d: Buffer, from: 'person' | 'cluster') => {
    if ((channel === 0 || channel === 4) !== (from === 'person')) return;
    if (channel === 3) {
      if (result.length < 10_000) result += d.toString('utf8');
      return;
    }
    if (channel === 4) {
      try {
        const s = JSON.parse(d.toString('utf8')) as { Width: number; Height: number };
        recorder?.add('resize', { c: 1, cols: s.Width, rows: s.Height });
      } catch {
        /* not a size */
      }
      return;
    }
    if (channel < 0 || channel > 2) return;
    size[channel]! += d.length;
    const k = KIND[channel]!;
    if (terminal && channel === 0) return; // what is typed unseen is a password
    if (!terminal && size[channel]! > COMMAND_BYTES) {
      if (!cut[channel]) {
        cut[channel] = true;
        recorder?.partial();
        recorder?.add('cut', { c: 1, of: k });
      }
      return;
    }
    const text = words[channel]!.write(d);
    if (text) recorder?.add(k, { c: 1, d: text });
  };
  const end = () => {
    try {
      const s = JSON.parse(result) as {
        status?: string;
        message?: string;
        details?: { causes?: { reason?: string; message?: string }[] };
      };
      const code =
        s.status === 'Success'
          ? 0
          : Number(s.details?.causes?.find((c) => c.reason === 'ExitCode')?.message ?? Number.NaN);
      if (Number.isNaN(code)) recorder?.add('refused', { c: 1, message: s.message ?? '' });
      else recorder?.add('exit', { c: 1, code });
    } catch {
      /* the line broke before the end */
    }
    recorder?.add('end', { c: 1, bytesIn: size[0], bytesOut: size[1] });
  };
  return { seen, end };
}

export function kubernetesGateway(ctx: GateContext, settings: KubernetesSettings, token: string): CleanUp {
  const { local } = ctx;
  const born = Date.now();
  let first = true;
  // The connection that is open already, unless it waited so long that the cluster has hung up.
  const open = () => {
    if (first && Date.now() - born < 5000) {
      first = false;
      return Promise.resolve(ctx.stream);
    }
    first = false;
    return ctx.open();
  };
  const o: AskCluster = { open, host: ctx.host, settings, token, label: ctx.actorLabel, owner: ctx.owner };
  const agent = agentFor(o);
  const said = (h: IncomingHttpHeaders) => {
    const c = h['kubectl-command'];
    return typeof c === 'string' ? { command: c.slice(0, 200) } : {};
  };
  const log = (a: Asked, h: IncomingHttpHeaders, code: number, reason?: string) => {
    if (a.discovery) return;
    ctx.requested(
      code < 400 ? 'success' : code === 401 || code === 403 ? 'denied' : 'failure',
      {
        verb: a.verb,
        resource: a.group ? `${a.resource}.${a.group}` : a.resource,
        ...(a.sub ? { subresource: a.sub } : {}),
        ...(a.namespace ? { namespace: a.namespace } : {}),
        ...(a.name ? { name: a.name } : {}),
        status: code,
        ...said(h),
      },
      reason,
    );
  };
  const lost = (e: Error) => {
    ctx.problem(e.message);
    return 'the cluster could not be reached. Tell your administrator.';
  };
  const check = (req: IncomingMessage): { asked: Asked & { path: string } } | { no: string } => {
    if (fromPage(req.headers)) return { no: "web pages can't use this address" };
    const asked = understand(req.method ?? '', req.url ?? '');
    if (typeof asked === 'string') return { no: asked };
    const no = refusal(asked, settings.namespaces);
    if (no) {
      log(asked, req.headers, 403, no);
      return { no };
    }
    return { asked };
  };

  const server = http.createServer({ requestTimeout: 0, keepAliveTimeout: 0, maxHeaderSize: 64 * 1024 }, (req, res) => {
    const c = check(req);
    if ('no' in c) {
      req.resume();
      res.writeHead(403, { 'content-type': 'application/json' }).end(status(403, c.no));
      return;
    }
    // Every request that went out is in the log, also when nobody waited for its answer.
    let logged = false;
    const once = (code: number, reason?: string) => {
      if (!logged) {
        logged = true;
        log(c.asked, req.headers, code, reason);
      }
    };
    // nosemgrep: dnb-server-request -- the app's cluster, over the connector's stream
    const up = https.request(
      {
        agent,
        method: req.method,
        path: c.asked.path,
        headers: {
          ...pick(req.headers, PASSED),
          ...(req.headers['transfer-encoding'] ? { 'transfer-encoding': 'chunked' } : {}),
          ...identity(o),
        },
      },
      (r) => {
        const code = r.statusCode ?? 502;
        if (code === 401) ctx.problem('the cluster does not accept the token');
        try {
          if (code < 200 || code > 599) throw new Error(`the cluster answered with the impossible status ${code}`);
          res.writeHead(code, Object.fromEntries(Object.entries(r.headers).filter(([k]) => !HOP.has(k))));
        } catch (e) {
          // Thrown here, it would end the program for everybody.
          once(502, 'the cluster sent an answer that is none');
          up.destroy();
          if (!res.headersSent)
            res.writeHead(502, { 'content-type': 'application/json' }).end(status(502, lost(e as Error)));
          return;
        }
        once(code);
        res.flushHeaders(); // "watch" answers for hours: the start must arrive now
        pipeline(wholeOrError(r, req.method ?? ''), res, () => undefined);
      },
    );
    up.on('error', (e) => {
      once(502, 'the cluster did not answer');
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (res.destroyed) return;
      res.writeHead(502, { 'content-type': 'application/json' }).end(status(502, lost(e)));
    });
    res.on('close', () => {
      if (!res.writableFinished) {
        once(499, 'the program hung up before the answer');
        up.destroy();
      }
    });
    pipeline(req, up, () => undefined);
  });

  server.on('upgrade', (req: IncomingMessage, line: Duplex, early: Buffer) => {
    const refuse = (code: number, why: string) => {
      const body = status(code, why);
      line.end(
        `HTTP/1.1 ${code} Refused\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`,
      );
    };
    line.on('error', () => undefined);
    const c = check(req);
    if ('no' in c) {
      refuse(403, c.no);
      return;
    }
    const a = c.asked;
    if (a.resource !== 'pods' || (a.sub !== 'exec' && a.sub !== 'attach')) {
      refuse(403, 'this kind of connection is not available through DNB');
      return;
    }
    // The older way (SPDY) can't be recorded here. Plain channels only: the base64 kind would hide from the recording.
    const offered = String(req.headers['sec-websocket-protocol'] ?? '')
      .split(',')
      .map((p) => p.trim())
      .filter((p) => /^(v[1-5]\.)?channel\.k8s\.io$/.test(p));
    if (!/^websocket$/i.test(req.headers.upgrade ?? '') || !offered.length) {
      log(a, req.headers, 403, 'not a WebSocket');
      refuse(403, 'exec needs kubectl 1.31 or newer, and a cluster with 1.30 or newer');
      return;
    }
    const wanted = execQuery(a.path);
    if (typeof wanted === 'string') {
      log(a, req.headers, 403, wanted);
      refuse(403, wanted);
      return;
    }
    const terminal = wanted.on('tty');
    // What is typed in a terminal is only seen in its output.
    if (terminal && !wanted.on('stdout')) {
      log(a, req.headers, 403, 'a terminal without output');
      refuse(403, 'a terminal without its output is not available through DNB: it could not be recorded');
      return;
    }
    const what = a.sub === 'attach' ? '(attached)' : wanted.command.join(' ');

    const begin = async () => {
      const recorder = await ctx.record();
      await recorder?.setLogin(`${a.namespace}/${a.name}`);
      await ctx.watched?.();
      if (line.destroyed) return;
      recorder?.add('start', {
        c: 1,
        kind: 'exec',
        command: what.slice(0, 100_000),
        ...(terminal ? { cols: 80, rows: 24 } : {}),
      });
      // nosemgrep: dnb-server-request -- the app's cluster, over the connector's stream
      const up = https.request({
        agent,
        method: 'GET',
        path: wanted.path,
        headers: {
          ...pick(req.headers, WS_PASSED),
          connection: 'Upgrade',
          upgrade: 'websocket',
          'sec-websocket-protocol': offered.join(', '),
          ...identity(o),
        },
      });
      up.on('error', (e) => {
        log(a, req.headers, 502, 'the cluster did not answer');
        if (!line.destroyed) refuse(502, lost(e));
      });
      up.on('response', (r) => {
        let text = '';
        r.setEncoding('utf8');
        r.on('data', (d: string) => {
          if (text.length < 10_000) text += d;
        });
        r.on('end', () => {
          log(a, req.headers, r.statusCode ?? 502);
          recorder?.add('refused', { c: 1, message: text.slice(0, 1000) });
          line.end(
            `HTTP/1.1 ${r.statusCode} Refused\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(text)}\r\nconnection: close\r\n\r\n${text}`,
          );
        });
      });
      up.on('upgrade', (r: IncomingMessage, far: Duplex, head: Buffer) => {
        log(a, req.headers, 101);
        far.on('error', () => undefined);
        const tap = tapExec(recorder, terminal);
        const down = new FrameTap((channel, d) => tap.seen(channel, d, 'cluster'));
        line.write(
          `HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ${r.headers['sec-websocket-accept'] ?? ''}\r\nsec-websocket-protocol: ${r.headers['sec-websocket-protocol'] ?? ''}\r\n\r\n`,
        );
        const sent = new FrameTap((channel, d) => tap.seen(channel, d, 'person'), true);
        if (early.length) sent.write(early);
        if (head.length) down.write(head);
        pipeline(line, sent, far, (e) => {
          if (e) far.destroy();
        });
        pipeline(far, down, line, () => {
          tap.end();
          line.destroy();
          ctx.finish('the command ended');
        });
      });
      up.end();
    };
    begin().catch((e: unknown) => {
      if (!line.destroyed) refuse(403, (e as Error).message);
    });
  });
  server.on('clientError', (_e, s) => s.destroy());
  local.on('close', () => ctx.finish('the connection was closed'));
  server.emit('connection', local);
  return () => {
    agent.destroy();
    server.closeAllConnections();
  };
}
