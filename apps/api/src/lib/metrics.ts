import client from 'prom-client';

/** Prometheus metrics. Names follow `zt_<subsystem>_<name>_<unit>` conventions. */
export function createMetrics() {
  const registry = new client.Registry();
  client.collectDefaultMetrics({ register: registry, prefix: 'zt_process_' });
  const m = {
    registry,
    httpDuration: new client.Histogram({ name: 'zt_http_request_duration_seconds', help: 'API latency', labelNames: ['method', 'route', 'status'], buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5], registers: [registry] }),
    httpErrors: new client.Counter({ name: 'zt_http_errors_total', help: 'HTTP 5xx responses', labelNames: ['route'], registers: [registry] }),
    accessRequests: new client.Counter({ name: 'zt_access_requests_total', help: 'Access decisions by outcome', labelNames: ['outcome', 'sensitivity'], registers: [registry] }),
    accessDenies: new client.Counter({ name: 'zt_access_denies_total', help: 'Denied access requests by reason code', labelNames: ['code'], registers: [registry] }),
    policyEvalSeconds: new client.Histogram({ name: 'zt_policy_evaluation_duration_seconds', help: 'Policy evaluation latency', buckets: [0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05], registers: [registry] }),
    failedLogins: new client.Counter({ name: 'zt_auth_failed_logins_total', help: 'Failed login attempts', labelNames: ['reason'], registers: [registry] }),
    logins: new client.Counter({ name: 'zt_auth_logins_total', help: 'Successful logins', labelNames: ['method'], registers: [registry] }),
    postureFailures: new client.Counter({ name: 'zt_device_posture_failures_total', help: 'Posture check failures by check', labelNames: ['check'], registers: [registry] }),
    activeSessions: new client.Gauge({ name: 'zt_access_sessions_active', help: 'Active application access sessions', registers: [registry] }),
    connectors: new client.Gauge({ name: 'zt_connectors', help: 'Connectors by status', labelNames: ['status'], registers: [registry] }),
    tunnelRequests: new client.Counter({ name: 'zt_tunnel_requests_total', help: 'Requests proxied through connectors', labelNames: ['result'], registers: [registry] }),
    auditEvents: new client.Counter({ name: 'zt_audit_events_total', help: 'Audit events written', labelNames: ['action', 'result'], registers: [registry] }),
  };
  return m;
}
export type Metrics = ReturnType<typeof createMetrics>;
