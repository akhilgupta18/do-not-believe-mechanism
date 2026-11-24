import type { FastifyInstance } from 'fastify';
import authRoutes from './auth.ts';
import directoryRoutes from './directory.ts';
import appRoutes from './apps.ts';
import connectorRoutes from './connectors.ts';
import policyRoutes from './policies.ts';
import portalRoutes from './portal.ts';
import deviceRoutes from './devices.ts';
import identityRoutes from './identity.ts';
import onboardingRoutes from './onboarding.ts';
import opsRoutes from './ops.ts';
import demoRoutes from './demo.ts';

export async function registerRoutes(app: FastifyInstance) {
  await authRoutes(app);
  await directoryRoutes(app);
  await appRoutes(app);
  await connectorRoutes(app);
  await policyRoutes(app);
  await portalRoutes(app);
  await deviceRoutes(app);
  await identityRoutes(app);
  await onboardingRoutes(app);
  await opsRoutes(app);
  if (app.deps.config.demoMode) await demoRoutes(app);
}
