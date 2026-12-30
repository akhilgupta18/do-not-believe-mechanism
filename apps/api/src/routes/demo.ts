import type { FastifyInstance } from 'fastify';
import { DEVICE_COOKIE } from '../app.ts';
import { newToken, sha256 } from '../lib/crypto.ts';
import { notFound } from '../lib/errors.ts';
import { auditBase, requireAuth, route } from '../lib/http.ts';

/** DEMO-ONLY helpers. Registered only when DNB_DEMO_MODE is on (never in production). */
export default async function demoRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/devices/:id/use-demo',
      summary: 'DEMO ONLY: bind a seeded device to this browser',
      tag: 'Demo',
    },
    async (req, reply) => {
      const a = requireAuth(req);
      const token = newToken('dnbdev');
      const d = await db.one<{ name: string }>(
        `UPDATE devices SET browser_token_hashes = (array_prepend($3::text, browser_token_hashes))[1:10] WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL AND lost_at IS NULL RETURNING name`,
        [req.params.id, a.userId, sha256(token)],
      );
      if (!d) throw notFound('Device');
      reply.setCookie(DEVICE_COOKIE, token, {
        path: '/',
        httpOnly: true,
        sameSite: 'lax',
        secure: config.publicUrl.startsWith('https://'),
        maxAge: 30 * 24 * 3600,
      });
      await audit.record({
        ...auditBase(req),
        action: 'device.bound',
        result: 'info',
        target: { type: 'device', id: req.params.id, label: d.name },
        deviceId: req.params.id,
        reason: 'Demo device bound to browser',
      });
      return { ok: true };
    },
  );
}
