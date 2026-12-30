import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { MAX_BAD_FILES, SHA256, type DeviceHealth } from '@dnb/policy';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, likeParam, requirePerm, route, safeName } from '../lib/http.ts';
import { MAX_APPROVALS, settleSignals } from '../services/detections.ts';
import { recomputePostures } from '../services/posture.ts';

const sha256 = z.string().trim().toLowerCase().regex(SHA256, 'A SHA-256 value has 64 characters: 0-9 and a-f');
const EMPTY = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/** Simple detections: the list of known-bad files, and the approval of new startup entries. */
export default async function detectionRoutes(app: FastifyInstance) {
  const { db, audit, metrics } = app.deps;

  route(
    app,
    {
      method: 'GET',
      url: '/api/bad-files',
      summary: 'List of known-bad files (SHA-256): the newest 200, or those matching q',
      tag: 'Devices',
      permission: 'settings:read',
      query: z.object({ q: z.string().max(100).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'settings:read');
      const items = await db.query(
        `SELECT b.sha256, b.label, b.added_at, u.email AS added_by_email FROM bad_files b LEFT JOIN users u ON u.id = b.added_by WHERE b.tenant_id = $1 AND ($2::text IS NULL OR b.sha256 LIKE $2 OR lower(b.label) LIKE $2) ORDER BY b.added_at DESC, b.sha256 LIMIT 200`,
        [a.tenantId, likeParam(query.q)],
      );
      return {
        items,
        total: (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM bad_files WHERE tenant_id = $1`, [
          a.tenantId,
        ]))!.n,
        max: MAX_BAD_FILES,
      };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/bad-files',
      summary: 'Add known-bad files; computers look for them at their next check-in',
      tag: 'Devices',
      permission: 'settings:write',
      body: z.object({
        files: z
          .array(z.object({ sha256, label: safeName(80).optional() }))
          .min(1)
          .max(1000),
      }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change the list of known-bad files');
      if (body.files.some((f) => f.sha256 === EMPTY))
        throw new AppError(
          'VALIDATION_FAILED',
          'One of these is the SHA-256 of an empty file. Empty files are everywhere and harmless: remove it from your list.',
        );
      const names = new Map<string, string | null>();
      for (const f of body.files) names.set(f.sha256, names.get(f.sha256) ?? f.label ?? null); // listed twice: the first name counts
      const files = [...names];
      const added = await db.tx(async (t) => {
        await t.query(`SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, [a.tenantId]); // two people adding at once must not pass the limit together
        const rows = await t.query<{ sha256: string }>(
          `INSERT INTO bad_files (tenant_id, sha256, label, added_by) SELECT $1, f.s, f.l, $4 FROM unnest($2::text[], $3::text[]) AS f(s, l) ON CONFLICT DO NOTHING RETURNING sha256`,
          [a.tenantId, files.map(([s]) => s), files.map(([, l]) => l), a.userId],
        );
        const n = (await t.one<{ n: number }>(`SELECT count(*)::int AS n FROM bad_files WHERE tenant_id = $1`, [
          a.tenantId,
        ]))!.n;
        if (n > MAX_BAD_FILES)
          throw new AppError(
            'CONFLICT',
            `The list can hold ${MAX_BAD_FILES} files. Remove some that are no longer needed first.`,
          );
        return rows.map((r) => r.sha256);
      });
      if (added.length)
        await audit.record({
          ...auditBase(req),
          action: 'bad_files.added',
          result: 'success',
          target: { type: 'tenant', id: a.tenantId },
          reason: `${added.length} added`,
          details: {
            count: added.length,
            files: files
              .filter(([s]) => added.includes(s))
              .slice(0, 50)
              .map(([s, label]) => ({ sha256: s, label })),
          },
        });
      reply.status(201);
      return { added: added.length, known: files.length - added.length };
    },
  );
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/bad-files/:sha256',
      summary: 'Take a file off the list of known-bad files',
      tag: 'Devices',
      permission: 'settings:write',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change the list of known-bad files');
      const hash = req.params.sha256!;
      const f = await db.one<{ label: string | null }>(
        `DELETE FROM bad_files WHERE tenant_id = $1 AND sha256 = $2 RETURNING label`,
        [a.tenantId, hash],
      );
      if (!f) throw notFound('File');
      const signalsResolved = await settleSignals(db, a.tenantId, hash, a.userId);
      await audit.record({
        ...auditBase(req),
        action: 'bad_files.removed',
        result: 'success',
        target: { type: 'bad_file', id: hash, label: f.label ?? hash.slice(0, 12) },
        details: { signalsResolved },
      });
      return {
        ok: true,
        signalsResolved,
        devicesRechecked: await forget(a.tenantId, 'knownBadFiles', 'found', { sha256: hash }, req.id),
      };
    },
  );

  /** Drop something that no longer counts from every computer it was found on: no need to wait for their next check-in. */
  const forget = async (
    tenantId: string,
    check: 'knownBadFiles' | 'startupEntries',
    field: 'found' | 'added',
    item: Record<string, string>,
    requestId: string,
  ) => {
    const ids = await db.query<{ id: string }>(
      `UPDATE devices SET health = jsonb_set(health, ARRAY[$2, $3], COALESCE((SELECT jsonb_agg(x) FROM jsonb_array_elements(health->$2->$3) x WHERE NOT x @> $4::jsonb), '[]'::jsonb))
        WHERE tenant_id = $1 AND deleted_at IS NULL AND health->$2->$3 @> jsonb_build_array($4::jsonb) RETURNING id`,
      [tenantId, check, field, JSON.stringify(item)],
    );
    await recomputePostures(
      db,
      audit,
      metrics,
      tenantId,
      ids.map((x) => x.id),
      requestId,
    );
    return ids.length;
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/startup-approvals',
      summary: 'Approved startup entries (the newest 200, or those matching q)',
      tag: 'Devices',
      permission: 'devices:read',
      query: z.object({ q: z.string().max(100).optional() }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'devices:read');
      return {
        items: await db.query(
          `SELECT s.id, s.kind, s.path, s.runs, s.sha256, s.approved_at, u.email AS approved_by_email FROM approved_startup_entries s LEFT JOIN users u ON u.id = s.approved_by WHERE s.tenant_id = $1 AND ($2::text IS NULL OR lower(s.path) LIKE $2) ORDER BY s.approved_at DESC, s.id LIMIT 200`,
          [a.tenantId, likeParam(query.q)],
        ),
      };
    },
  );
  // Only what a computer really reported can be approved, so nobody types a path and a checksum by hand.
  route(
    app,
    {
      method: 'POST',
      url: '/api/devices/:id/startup-entries/approve',
      summary: 'Approve a new startup entry, with exactly this content, on all computers',
      tag: 'Devices',
      permission: 'devices:write',
      body: z.object({ path: z.string().min(1).max(200), sha256 }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'devices:write');
      denyInEmergencySession(a, 'approve startup entries');
      const d = await db.one<{ name: string; health: DeviceHealth | null }>(
        `SELECT name, health FROM devices WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [a.tenantId, req.params.id],
      );
      if (!d) throw notFound('Device');
      const e = d.health?.startupEntries?.added?.find((x) => x.path === body.path && x.sha256 === body.sha256);
      if (!e)
        throw new AppError(
          'CONFLICT',
          'This entry changed or is no longer there. Reload the page and look again before approving.',
        );
      // Counted and added under the organization's lock (as bad files are): two approvals at once must not pass the limit
      // together, or the agents, which keep MAX_APPROVALS keys, would report the extra one forever.
      await db.tx(async (t) => {
        await t.query(`SELECT 1 FROM tenants WHERE id = $1 FOR UPDATE`, [a.tenantId]);
        if (
          (await t.one<{ n: number }>(`SELECT count(*)::int AS n FROM approved_startup_entries WHERE tenant_id = $1`, [
            a.tenantId,
          ]))!.n >= MAX_APPROVALS
        )
          throw new AppError(
            'CONFLICT',
            `There can be ${MAX_APPROVALS} approved startup entries. Take back some that are no longer needed first (Settings).`,
          );
        await t.query(
          `INSERT INTO approved_startup_entries (tenant_id, id, path, sha256, kind, runs, approved_by) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
          [a.tenantId, newId('sua'), e.path, e.sha256, e.kind, e.runs ?? null, a.userId],
        );
      });
      await audit.record({
        ...auditBase(req),
        action: 'startup_entry.approved',
        result: 'success',
        target: { type: 'device', id: req.params.id, label: d.name },
        deviceId: req.params.id,
        reason: e.path,
        details: { ...e },
      });
      return {
        ok: true,
        devicesRechecked: await forget(
          a.tenantId,
          'startupEntries',
          'added',
          { path: e.path, sha256: e.sha256 },
          req.id,
        ),
      };
    },
  );
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/startup-approvals/:id',
      summary: 'Take back the approval of a startup entry (computers that have it report it again)',
      tag: 'Devices',
      permission: 'devices:write',
    },
    async (req) => {
      const a = requirePerm(req, 'devices:write');
      denyInEmergencySession(a, 'change approved startup entries');
      const e = await db.one<{ path: string; sha256: string }>(
        `DELETE FROM approved_startup_entries WHERE tenant_id = $1 AND id = $2 RETURNING path, sha256`,
        [a.tenantId, req.params.id],
      );
      if (!e) throw notFound('Approval');
      await audit.record({
        ...auditBase(req),
        action: 'startup_entry.approval_removed',
        result: 'success',
        target: { type: 'startup_entry', id: req.params.id, label: e.path },
        details: e,
      });
      return { ok: true };
    },
  );
}
