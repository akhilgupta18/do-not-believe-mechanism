/**
 * One program, two jobs. In a small installation one copy does both (`all`). Otherwise they run apart, so that a fault in one doesn't
 * take the other with it:
 *
 *  - `traffic`: the apps' own addresses, connectors, SSH, databases and Kubernetes. Everything that carries the bytes of apps, and
 *    reads the protocols of programs and servers nobody here controls.
 *  - `api`: signing in, the portal, the console, rules, accounts, and the jobs in the background.
 *
 * Both use the same database and keys. What one needs from the other (the console tests an app, a connector is attached to a traffic
 * copy) goes the way copies have always helped each other (cluster.ts). Whoever stands in front sends each request to the right one;
 * one that arrives at the wrong one is refused, so the traffic part has no accounts, settings or rules to attack.
 */
export type Part = 'all' | 'api' | 'traffic';
export const PARTS: readonly Part[] = ['all', 'api', 'traffic'];

/** Also written in apps/gateway/main.go and the HTTPRoutes of the Helm chart. */
export const TRAFFIC_PATHS = ['/connector/', '/api/tunnel/', '/api/portal/console'] as const;
const BOTH = ['/internal/', '/healthz', '/readyz', '/metrics'];

/** Who answers this route (as the router matched it, so no other spelling gets past). */
export function partOf(route: string): 'api' | 'traffic' | 'both' {
  if (BOTH.some((p) => route.startsWith(p))) return 'both';
  return route.startsWith('/__dnb_app/') || TRAFFIC_PATHS.some((p) => route.startsWith(p)) ? 'traffic' : 'api';
}
/** `route` undefined: no such route; the console's pages are found that way, so that is for the api part. */
export const serves = (part: Part, route: string | undefined): boolean =>
  part === 'all' || [part, 'both'].includes(partOf(route ?? '/'));
