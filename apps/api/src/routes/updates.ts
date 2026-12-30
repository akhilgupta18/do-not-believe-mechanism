import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError } from '../lib/errors.ts';
import { auditBase, requirePerm, route, type AuthContext } from '../lib/http.ts';
import { seesInstallation } from '../services/tenant.ts';
import { assess } from '../lib/releases.ts';
import { asSystem } from '../db/scope.ts';
import { checkNow, currentReleases, storeReleases, updateStatus, updateSweep } from '../services/updates.ts';

/** Settings → Version and updates: what runs here, what is newer, and known vulnerabilities (services/updates.ts). */
export default async function updateRoutes(app: FastifyInstance) {
  const { db, config, audit } = app.deps;

  /** The running version, its vulnerabilities and the release file belong to the installation: only the super admins of
   *  the organization that runs it (as on the overview), never another organization in a hosted installation. */
  const operator = async (a: AuthContext) => {
    if (!(await seesInstallation(db, config.operatorTenant, a)))
      throw new AppError('NOT_FOUND', 'Version information is for the organization that runs this installation.');
    return a;
  };
  const status = async (tenantId: string) => {
    const info = await currentReleases(db, config);
    const rows = await db.query<{ name: string; version: string }>(
      `SELECT name, version FROM connectors WHERE tenant_id = $1 AND deleted_at IS NULL AND version IS NOT NULL ORDER BY name LIMIT 500`,
      [tenantId],
    );
    const connectors = info
      ? rows.map((c) => ({ ...c, ...assess(c.version, info) })).map(({ newer: _n, ...c }) => c)
      : [];
    return {
      ...(await updateStatus(db, config)),
      connectors: connectors.filter((c) => c.version !== c.latest || c.advisories.length),
    };
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/updates',
      summary: 'Running version, newer releases and known vulnerabilities',
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => status((await operator(requirePerm(req, 'settings:read'))).tenantId),
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/updates/import',
      summary: 'Import the signed release file (for installations without internet access)',
      tag: 'Settings',
      permission: 'settings:write',
      body: z.object({ file: z.string().min(2).max(800_000) }),
    },
    async (req, _r, { body }) => {
      const a = await operator(requirePerm(req, 'settings:write'));
      const r = await storeReleases(db, config, body.file);
      if (r.changed) {
        await audit.record({
          ...auditBase(req),
          action: 'system.releases_imported',
          result: 'success',
          details: {
            generatedAt: r.info.generatedAt,
            releases: r.info.releases.length,
            advisories: r.info.advisories.length,
          },
        });
        await asSystem(() => updateSweep(app.deps));
      }
      return status(a.tenantId);
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/updates/check',
      summary: 'Fetch the release file now (only if the operator set DNB_UPDATE_URL)',
      tag: 'Settings',
      permission: 'settings:write',
      rateLimit: { max: 5, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = await operator(requirePerm(req, 'settings:write'));
      if (!config.updateUrl)
        throw new AppError(
          'CONFLICT',
          'Automatic checks are off (DNB_UPDATE_URL is not set). Import the release file instead.',
        );
      const r = await checkNow(app.deps);
      await asSystem(() => updateSweep(app.deps));
      await audit.record({
        ...auditBase(req),
        action: 'system.update_checked',
        result: r.ok ? 'success' : 'failure',
        reason: r.error ?? undefined,
      });
      return status(a.tenantId);
    },
  );
}
