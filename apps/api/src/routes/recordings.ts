import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import {
  auditBase,
  denyInEmergencySession,
  likeParam,
  provedFactor,
  requirePerm,
  route,
  safeText,
} from '../lib/http.ts';
import { stopSession } from '../services/signIn/watch.ts';
import { readRecording } from '../services/signIn/recorder.ts';

const COLS = `r.id, r.application_id AS app_id, ap.name AS app_name, r.actor_type, r.actor_id, r.actor_label, r.kind, r.login, r.started_at, r.ended_at, r.end_reason, r.events, r.bytes::int8::text AS bytes, r.incomplete,
  (r.watch_needed AND r.watched_at IS NULL AND r.ended_at IS NULL) AS waiting, (SELECT w.email FROM users w WHERE w.id = r.watched_by) AS watched_by`;
/** Chunks per answer: at most a few megabytes of text. */
const CHUNKS = 20;

/** Recorded SSH and database sessions. Opening one is itself an event in the audit log. */
export default async function recordingRoutes(app: FastifyInstance) {
  const { db, audit, keys } = app.deps;
  /** Who read what since this process started: going on with a recording is not a new viewing. */
  /** Who read which recording last, and when: following one live asks every two seconds, and is noted once. */
  const readers = new Map<string, number>();
  const AGAIN_MS = 5 * 60_000;

  route(
    app,
    {
      method: 'GET',
      url: '/api/recordings',
      summary: 'Recorded SSH and database sessions, newest first (at most 100; before: the next ones)',
      tag: 'Sessions',
      view: 'recordings',
      permission: 'recordings:read',
      query: z.object({
        q: z.string().max(100).optional(),
        appId: z.string().max(64).optional(),
        actorId: z.string().max(64).optional(),
        before: z.iso.datetime({ offset: true }).optional(),
      }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'recordings:read');
      const rows = await db.query(
        `SELECT ${COLS} FROM session_recordings r JOIN applications ap ON ap.id = r.application_id
        WHERE r.tenant_id = $1 AND ($2::text IS NULL OR r.application_id = $2) AND ($3::text IS NULL OR r.actor_id = $3) AND ($4::timestamptz IS NULL OR r.started_at < $4)
          AND ($5::text IS NULL OR lower(r.actor_label) LIKE $5 OR lower(ap.name) LIKE $5 OR lower(r.login) LIKE $5)
        ORDER BY r.started_at DESC LIMIT 101`,
        [a.tenantId, query.appId ?? null, query.actorId ?? null, query.before ?? null, likeParam(query.q)],
      );
      return { items: rows.slice(0, 100), more: rows.length > 100 };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/recordings/:id',
      summary: 'What was recorded in one session (from: the part to go on with)',
      tag: 'Sessions',
      permission: 'recordings:read',
      query: z.object({ from: z.coerce.number().int().min(0).default(0) }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'recordings:read');
      const r = await db.one<{
        id: string;
        tenant_id: string;
        key_enc: string;
        chunks: number;
        app_id: string;
        app_name: string;
        actor_label: string;
        ended_at: Date | null;
      }>(
        `SELECT ${COLS}, r.tenant_id, r.key_enc, r.chunks FROM session_recordings r JOIN applications ap ON ap.id = r.application_id WHERE r.tenant_id = $1 AND r.id = $2`,
        [a.tenantId, req.params.id],
      );
      if (!r) throw notFound('Recording');
      // First the note, then the content; also for whoever starts in the middle.
      const reader = `${a.userId}|${r.id}`;
      const noted = Date.now() - (readers.get(reader) ?? 0) < AGAIN_MS;
      if (readers.size > 10_000) readers.clear();
      readers.set(reader, Date.now());
      if (!noted)
        await audit.record({
          ...auditBase(req),
          action: 'recording.viewed',
          result: 'success',
          target: { type: 'recording', id: r.id, label: `${r.actor_label} → ${r.app_name}` },
          details: { live: r.ended_at === null },
        });
      // Whoever let the session start is still looking.
      if (r.ended_at === null)
        await db.query(
          `UPDATE session_recordings SET watch_seen_at = now() WHERE id = $1 AND watched_by = $2 AND ended_at IS NULL`,
          [r.id, a.userId],
        );
      const { key_enc: _k, tenant_id: _t, chunks: _c, ...recording } = r;
      // `upTo`: where to go on, also when the session still runs and there is nothing more yet.
      try {
        const part = await readRecording(db, keys, r, Math.min(query.from, r.chunks), CHUNKS);
        return { recording, ...part, upTo: part.next ?? r.chunks };
      } catch (e) {
        req.log.error({ err: e, recording: r.id }, 'a recording could not be read');
        throw new AppError('CONFLICT', "This recording is damaged or its key was destroyed: it can't be shown.");
      }
    },
  );

  /** A running session of this organization; not one of the person's own, and not with an emergency account. */
  const running = async (req: FastifyRequest<{ Params: Record<string, string> }>, what: string) => {
    const a = requirePerm(req, 'sessions:write');
    requirePerm(req, 'recordings:read');
    const r = await db.one<{
      id: string;
      actor_id: string;
      acts_for: string | null;
      actor_label: string;
      app_name: string;
      access_session_id: string | null;
      ended_at: Date | null;
      watch_needed: boolean;
    }>(
      `SELECT r.id, r.actor_id, r.acts_for, r.actor_label, ap.name AS app_name, r.access_session_id, r.ended_at, r.watch_needed FROM session_recordings r JOIN applications ap ON ap.id = r.application_id WHERE r.tenant_id = $1 AND r.id = $2`,
      [a.tenantId, req.params.id],
    );
    if (!r) throw notFound('Recording');
    if (r.ended_at) throw new AppError('CONFLICT', `This session has ended: there is nothing to ${what}.`);
    return { a, r, target: { type: 'recording', id: r.id, label: `${r.actor_label} → ${r.app_name}` } };
  };

  route(
    app,
    {
      method: 'POST',
      url: '/api/recordings/:id/watch',
      summary:
        'Let a session start that waits for somebody to watch it, and watch it (it ends when you stop reading the recording)',
      tag: 'Sessions',
      permission: 'sessions:write',
    },
    async (req) => {
      const { a, r, target } = await running(req, 'watch');
      denyInEmergencySession(a, 'watch sessions');
      if (r.actor_id === a.userId || r.acts_for === a.userId)
        throw new AppError(
          'FORBIDDEN',
          r.acts_for
            ? 'This agent acts for you: somebody else has to watch it.'
            : 'Somebody else has to watch your session.',
        );
      if (!provedFactor(a))
        throw new AppError('REAUTH_REQUIRED', 'Letting a session start needs a sign-in with MFA or a passkey.');
      if (
        !(await db.one(
          `UPDATE session_recordings SET watched_by = $2, watched_at = now(), watch_seen_at = now() WHERE id = $1 AND watch_needed AND watched_at IS NULL AND ended_at IS NULL RETURNING id`,
          [r.id, a.userId],
        ))
      )
        throw new AppError('CONFLICT', "This session doesn't wait for anybody.");
      await audit.record({ ...auditBase(req), action: 'session.watched', result: 'success', target });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/recordings/:id/stop',
      summary: 'End a running SSH or database session now',
      tag: 'Sessions',
      permission: 'sessions:write',
      body: z
        .object({ reason: safeText(200).optional() })
        .strict()
        .prefault({}),
    },
    async (req, _r, { body }) => {
      const { a, r, target } = await running(req, 'end');
      // Its permission first, or the program would connect again with it.
      if (r.access_session_id)
        await db.query(
          `UPDATE access_sessions SET terminated_at = now(), terminated_by = $3, termination_reason = 'ended by an administrator' WHERE tenant_id = $1 AND id = $2 AND terminated_at IS NULL`,
          [a.tenantId, r.access_session_id, a.userId],
        );
      await audit.record({
        ...auditBase(req),
        action: 'session.stopped',
        result: 'success',
        target,
        reason: body.reason,
      });
      await stopSession(db, r.id);
      return { ok: true };
    },
  );
}
