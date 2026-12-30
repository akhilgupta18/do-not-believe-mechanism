import type { FastifyInstance, FastifyRequest } from 'fastify';
import { RELAY_HEADERS } from './ops.ts';
import type { WebSocket } from 'ws';
import { verifyInternal } from '../services/cluster.ts';
import { closeReason, COST_OF_A_PIECE, waitForSocket } from '../services/streams.ts';
import { EventEmitter } from 'node:events';
import { keepAlive, whenTaken } from '@dnb/shared/keepalive';
import { NotWaitingError, TunnelTimeoutError, type TunnelJob, type TunnelResult } from '../services/tunnel.ts';

/**
 * Replica-to-replica endpoints (multi-replica mode). HMAC-authenticated, never routed by the
 * ingress (see infra/kubernetes/control-plane.yaml), and they only ever act on THIS replica's
 * locally attached connectors (localOnly), so forwarding cannot loop.
 */
export default async function internalRoutes(app: FastifyInstance) {
  const { hub, streams, cluster } = app.deps;
  // Single use: a captured internal call can't be replayed inside its 60 s window (e.g. to repeat a
  // signed upstream write).
  const seen = new Map<string, number>();
  const deny = (req: FastifyRequest, body: string) => {
    if (
      !verifyInternal(
        cluster.key,
        req.method,
        req.url,
        body,
        req.headers as Record<string, unknown>,
        cluster.internalUrl,
      )
    )
      return true;
    // Keyed on the signed per-call nonce (two legitimate identical calls in one second differ by nonce).
    const nonce = String(req.headers['x-dnb-internal-nonce']);
    const now = Date.now();
    if (now >= nextSweep) {
      for (const [k, exp] of seen) if (exp < now) seen.delete(k);
      nextSweep = now + 10_000;
    }
    if (seen.has(nonce)) return true;
    seen.set(nonce, now + 2 * 60_000);
    return false;
  };
  let nextSweep = 0;

  await app.register(async (internal) => {
    // Cheap check BEFORE the (large) body is read: no fresh signed timestamp, no parsing.
    internal.addHook('onRequest', async (req, reply) => {
      // Replica-to-replica calls go pod to pod. Anything that came through the ingress (which always
      // adds X-Forwarded-For) is refused, even if the ingress's own block for /internal/ is missing.
      if (RELAY_HEADERS.some((h) => req.headers[h] !== undefined))
        return reply.status(404).send({ error: 'not found' });
      const ts = String(req.headers['x-dnb-internal-ts'] ?? '');
      if (
        !/^\d{9,11}$/.test(ts) ||
        Math.abs(Date.now() / 1000 - Number(ts)) > 60 ||
        typeof req.headers['x-dnb-internal-sig'] !== 'string'
      )
        return reply.status(401).send({ error: 'unauthorized' });
    });
    internal.addContentTypeParser(
      'application/json',
      { parseAs: 'string', bodyLimit: 16 * 1024 * 1024 },
      (_req, body, done) => done(null, body),
    );

    internal.post('/internal/v1/dispatch', async (req, reply) => {
      const raw = typeof req.body === 'string' ? req.body : '';
      if (deny(req, raw)) return reply.status(401).send({ error: 'unauthorized' });
      const { groupId, job, timeoutMs } = JSON.parse(raw) as {
        groupId: string;
        job: Omit<TunnelJob, 'id'>;
        timeoutMs: number;
      };
      try {
        return await hub.dispatch(groupId, job as never, Math.min(30_000, timeoutMs), { localOnly: true });
      } catch (e) {
        return reply
          .status(e instanceof TunnelTimeoutError ? 504 : e instanceof NotWaitingError ? 409 : 502)
          .send({ error: (e as Error).message });
      }
    });

    internal.post('/internal/v1/respond', async (req, reply) => {
      const raw = typeof req.body === 'string' ? req.body : '';
      if (deny(req, raw)) return reply.status(401).send({ error: 'unauthorized' });
      const { connectorId, jobId, result } = JSON.parse(raw) as {
        connectorId: string;
        jobId: string;
        result: TunnelResult;
      };
      return hub.respond(connectorId, jobId, result)
        ? { ok: true }
        : reply.status(404).send({ error: 'unknown or expired job' });
    });

    internal.get('/internal/v1/stream', { websocket: true }, async (socket: WebSocket, req) => {
      if (deny(req, '')) {
        socket.close(4401, 'unauthorized');
        return;
      }
      keepAlive(socket);
      const early: Buffer[] = [];
      let earlyBytes = 0;
      socket.on('message', (d: Buffer) => {
        early.push(d);
        earlyBytes += d.length + COST_OF_A_PIECE;
        if (earlyBytes > 256 * 1024) socket.pause();
      });
      // The requesting replica may give up while the connector opens the stream: remember it, so the
      // stream opened for nobody is ended instead of staying open on the connector forever.
      let gone = false;
      socket.once('close', () => {
        gone = true;
      });
      const q = req.query as Record<string, string>;
      let stream;
      try {
        stream = await streams.open(q.group!, q.app!, q.host!, Number(q.port), { localOnly: true });
      } catch (e) {
        socket.close(4503, closeReason((e as Error).message));
        return;
      }
      if (gone || socket.readyState !== socket.OPEN) {
        stream.end();
        return;
      }
      socket.resume();
      // Wire synchronously (no await between open and listeners): see routes/tunnel.ts.
      socket.removeAllListeners('message');
      for (const d of early) stream.write(d);
      // Backpressure both ways: a slow connector stream pauses this relay socket; a slow peer replica
      // pauses the connector stream (bounded memory on both replicas).
      let over = false;
      socket.on('message', (d: Buffer) => {
        if (over) return;
        if (!stream.write(d)) {
          socket.pause();
          stream.once('drain', () => socket.resume());
        }
      });
      const relayDrain = new EventEmitter();
      relayDrain.on('drain', () => stream.resume());
      stream.on('data', (d: Buffer) => {
        if (socket.readyState !== socket.OPEN) return;
        socket.send(d);
        if (socket.bufferedAmount >= 4 * 1024 * 1024) {
          stream.pause();
          waitForSocket(socket, relayDrain);
        }
      });
      // The last bytes may wait for a slow reader behind the other replica: closed once it has them.
      stream.on('close', (why?: string, lost?: boolean) => {
        over = true;
        socket.resume();
        whenTaken(socket, (taken) => {
          if (socket.readyState === socket.OPEN)
            socket.close(lost || !taken ? 4504 : 1000, closeReason(why ?? 'closed'));
        });
      });
      socket.on('close', (code) => stream.end(code !== 1000));
      socket.send('opened');
    });
  });
}
