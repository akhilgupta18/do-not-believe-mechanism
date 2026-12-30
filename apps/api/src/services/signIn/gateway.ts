import { EventEmitter } from 'node:events';
import { Duplex } from 'node:stream';
import type { AuditLog } from '../../lib/audit.ts';
import type { Db } from '../../db/index.ts';
import type { Keyring } from '../keys.ts';
import type { TunnelStream } from '../streams.ts';
import { kubernetesGateway } from './kubernetesGateway.ts';
import { mysqlGateway } from './mysqlGateway.ts';
import { within } from './postgresClient.ts';
import { postgresGateway } from './postgresGateway.ts';
import { Recorder } from './recorder.ts';
import type { DatabaseSettings, KubernetesSettings, SignInRow, SshSecret, SshSettings } from './settings.ts';
import { sshGateway } from './sshGateway.ts';
import { watcher, type LiveSessions } from './watch.ts';

/**
 * DNB between the person's program and the app, for apps it signs in to itself. To the tunnel (routes/tunnel.ts) this
 * looks like the stream to the app; the person's program talks to DNB, and DNB, signed in, to the app.
 */
export class GatewayStream extends EventEmitter implements TunnelStream {
  readonly sid: number;
  readonly connectorId: string;
  bytesIn = 0;
  bytesOut = 0;
  /** The person's end: the gateway reads what their program sent, and writes the answers. */
  readonly local: Duplex;
  private paused = false;
  private held?: () => void;
  private full = false;
  private over = false;
  private told = false;
  /** Once, when either side is done. */
  onOver?: (reason: string) => void;

  constructor(app: Pick<TunnelStream, 'sid' | 'connectorId'>) {
    super();
    this.sid = app.sid;
    this.connectorId = app.connectorId;
    this.local = new Duplex({
      read: () => {
        if (this.full) {
          this.full = false;
          this.emit('drain');
        }
      },
      write: (d: Buffer, _enc, cb) => {
        this.bytesIn += d.length;
        this.emit('data', d);
        if (this.paused) this.held = cb;
        else cb();
      },
    });
    this.local.on('error', () => undefined);
  }
  write(d: Buffer) {
    if (this.over) return true;
    this.bytesOut += d.length;
    this.full = !this.local.push(d);
    return !this.full;
  }
  pause() {
    this.paused = true;
  }
  resume() {
    this.paused = false;
    const cb = this.held;
    this.held = undefined;
    cb?.();
  }
  /** The person left, or access ended. */
  end() {
    this.close('the connection was closed');
    this.resume();
    this.local.destroy();
  }
  /** The gateway is done; what it wrote still reaches the person first. */
  finish(reason: string, lost = false) {
    if (this.over) return;
    const tell = () => {
      if (!this.told) {
        this.told = true;
        this.emit('close', reason, lost);
      }
    };
    this.close(reason);
    if (this.local.destroyed) {
      tell();
      return;
    }
    this.local.once('close', tell);
    this.local.end(() => {
      tell();
      this.local.destroy();
    });
  }
  private close(reason: string) {
    if (this.over) return;
    this.over = true;
    this.onOver?.(reason);
  }
}

export interface GateContext {
  local: Duplex;
  /** The connection to the app that is already open, and how to open another one. */
  stream: TunnelStream;
  open: () => Promise<TunnelStream>;
  host: string;
  appName: string;
  actorLabel: string;
  /** This person, or agent, in this app. */
  owner: string;
  recorder?: Recorder;
  /** Nothing goes to the app before this: somebody has to watch. Undefined: nobody has to. Servers hang up on whoever waits before signing in: open a new connection afterwards. */
  watched?: () => Promise<void>;
  /** Where the recording starts later: PostgreSQL with the first message that isn't a cancel request, Kubernetes with a command in a container. From then on `watched` counts. */
  record: () => Promise<Recorder | undefined>;
  /** Kubernetes: one request, for the audit log. */
  requested: (result: 'success' | 'denied' | 'failure', details: Record<string, unknown>, reason?: string) => void;
  finish: (reason: string, lost?: boolean) => void;
  /** For the administrator: what the person is told may be less. */
  problem: (why: string) => void;
}
/** What a gateway does when the session is over: close the app's side, remove what it created. */
export type CleanUp = () => Promise<void> | void;

export interface SignInDeps {
  db: Db;
  keys: Keyring;
  audit: AuditLog;
  live: LiveSessions;
  log: { warn: (o: object, m: string) => void };
}
export interface SignInSession {
  tenantId: string;
  requestId: string;
  accessSessionId?: string;
  actor: { type: 'user' | 'agent'; id: string; label: string };
  /** The person an agent acts for. */ actsFor?: string;
  app: { id: string; name: string; internal_host: string };
  signIn: SignInRow;
  stream: TunnelStream;
  open: () => Promise<TunnelStream>;
}

const CLEAN_UP_MS = 90_000;

export function openSignedIn(d: SignInDeps, s: SignInSession): TunnelStream {
  const gate = new GatewayStream(s.stream);
  const target = { type: 'application', id: s.app.id, label: s.app.name };
  const note = (
    action: string,
    result: 'info' | 'failure' | 'success' | 'denied',
    extra: { reason?: string; details?: Record<string, unknown> },
  ) =>
    d.audit.record({ tenantId: s.tenantId, actor: s.actor, action, result, target, requestId: s.requestId, ...extra });
  const quiet = (p: Promise<unknown>, what: string) => void p.catch((err: unknown) => d.log.warn({ err }, what));

  let recorder: Recorder | undefined;
  let forget: (() => void) | undefined;
  let watch: ReturnType<typeof watcher> | undefined;
  let cleanUp: CleanUp | undefined;
  let endedBecause: string | undefined;
  const wrapUp = async (reason: string) => {
    forget?.();
    watch?.close();
    // Whatever the app's server does (or doesn't): the recording gets its end.
    try {
      await within(Promise.resolve(cleanUp?.()), () => undefined, CLEAN_UP_MS);
    } catch (err) {
      d.log.warn({ err }, 'clean-up after a session failed');
    }
    s.stream.end();
    if (recorder)
      await note('session.recorded', 'info', {
        reason,
        details: {
          ...(s.accessSessionId ? { accessSessionId: s.accessSessionId } : {}),
          ...(await recorder.finish(reason)),
        },
      });
  };
  let told = false;
  const recordingId = () => recorder?.id;
  const waitFor = async (ready: Promise<void>) => {
    if (!told) {
      told = true;
      await note('session.waiting_for_watcher', 'info', { details: { recordingId: recordingId() } });
    }
    await ready;
  };
  let started = false;
  gate.onOver = (reason) => {
    endedBecause = reason;
    if (started) quiet(wrapUp(reason), 'closing a recorded session failed');
  };

  const record = async () => {
    if (!s.signIn.record || recorder) return recorder;
    recorder = await Recorder.start(d.db, d.keys, {
      tenantId: s.tenantId,
      applicationId: s.app.id,
      accessSessionId: s.accessSessionId,
      kind: s.signIn.kind,
      actor: s.actor,
      actsFor: s.actsFor,
      watch: s.signIn.watch,
    });
    recorder.onFailure = (why) => gate.finish(why, true);
    forget = d.live.add(recorder.id, (why) => gate.finish(why, true));
    if (s.signIn.watch) watch = watcher(d.db, recorder.id, (why) => gate.finish(why, true));
    // Kubernetes: the connection may have ended while this was made. Then the end has been and gone, and nobody else closes it.
    if (started && endedBecause !== undefined) {
      const reason = endedBecause;
      await wrapUp(reason);
      throw new Error(reason);
    }
    return recorder;
  };
  const reads = new Map<string, number>();
  const start = async () => {
    try {
      if (s.signIn.kind !== 'kubernetes' && s.signIn.kind !== 'postgres') await record();
      const secret = await d.keys.decrypt(s.tenantId, 'app.sign_in', s.signIn.secret_enc);
      if (endedBecause === undefined) {
        const ctx: GateContext = {
          local: gate.local,
          stream: s.stream,
          open: s.open,
          host: s.app.internal_host,
          appName: s.app.name,
          actorLabel: s.actor.label,
          owner: `${s.app.id}|${s.actor.type}|${s.actor.id}`,
          recorder,
          ...(s.signIn.watch ? { watched: () => waitFor(watch!.ready) } : {}),
          record,
          requested: (result, details, reason) => {
            // Programs that show a cluster ask the same every few seconds: once a minute is enough to know it.
            const what = JSON.stringify(details);
            const now = Date.now();
            if (result === 'success' && ['get', 'list', 'watch'].includes(String(details.verb))) {
              if (now - (reads.get(what) ?? 0) < 60_000) return;
              if (reads.size > 1000) reads.clear();
              reads.set(what, now);
            }
            quiet(
              note('kubernetes.request', result, {
                ...(reason ? { reason } : {}),
                details: { ...(s.accessSessionId ? { accessSessionId: s.accessSessionId } : {}), ...details },
              }),
              'audit failed',
            );
          },
          finish: (reason, lost) => gate.finish(reason, lost),
          problem: (why) => {
            recorder?.add('problem', { message: why });
            quiet(note('app.sign_in_failed', 'failure', { reason: why }), 'audit failed');
          },
        };
        if (s.signIn.kind === 'ssh')
          cleanUp = sshGateway(ctx, s.signIn.settings as SshSettings, JSON.parse(secret) as SshSecret);
        else if (s.signIn.kind === 'kubernetes')
          cleanUp = kubernetesGateway(ctx, s.signIn.settings as KubernetesSettings, secret);
        else
          cleanUp = (s.signIn.kind === 'mysql' ? mysqlGateway : postgresGateway)(
            ctx,
            s.signIn.settings as DatabaseSettings,
            secret,
          );
      }
    } catch (err) {
      d.log.warn({ err }, 'signing in to an app failed');
      gate.finish('DNB could not start this session', true);
    }
    started = true;
    if (endedBecause !== undefined) await wrapUp(endedBecause);
  };
  quiet(start(), 'closing a recorded session failed');
  return gate;
}
