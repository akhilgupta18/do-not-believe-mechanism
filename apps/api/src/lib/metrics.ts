import client from 'prom-client';

/** Prometheus metrics. Names follow `dnb_<subsystem>_<name>_<unit>` conventions. */
export function createMetrics() {
  const registry = new client.Registry();
  client.collectDefaultMetrics({ register: registry, prefix: 'dnb_process_' });
  const m = {
    registry,
    httpDuration: new client.Histogram({
      name: 'dnb_http_request_duration_seconds',
      help: 'API latency',
      labelNames: ['method', 'route', 'status'],
      buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5],
      registers: [registry],
    }),
    httpErrors: new client.Counter({
      name: 'dnb_http_errors_total',
      help: 'HTTP 5xx responses',
      labelNames: ['route'],
      registers: [registry],
    }),
    accessRequests: new client.Counter({
      name: 'dnb_access_requests_total',
      help: 'Access decisions by outcome',
      labelNames: ['outcome', 'sensitivity'],
      registers: [registry],
    }),
    accessDenies: new client.Counter({
      name: 'dnb_access_denies_total',
      help: 'Denied access requests by reason code',
      labelNames: ['code'],
      registers: [registry],
    }),
    policyEvalSeconds: new client.Histogram({
      name: 'dnb_policy_evaluation_duration_seconds',
      help: 'Policy evaluation latency',
      buckets: [0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05],
      registers: [registry],
    }),
    failedLogins: new client.Counter({
      name: 'dnb_auth_failed_logins_total',
      help: 'Failed login attempts',
      labelNames: ['reason'],
      registers: [registry],
    }),
    logins: new client.Counter({
      name: 'dnb_auth_logins_total',
      help: 'Successful logins',
      labelNames: ['method'],
      registers: [registry],
    }),
    postureFailures: new client.Counter({
      name: 'dnb_device_posture_failures_total',
      help: 'Posture check failures by check',
      labelNames: ['check'],
      registers: [registry],
    }),
    activeSessions: new client.Gauge({
      name: 'dnb_access_sessions_active',
      help: 'Active application access sessions',
      registers: [registry],
    }),
    connectors: new client.Gauge({
      name: 'dnb_connectors',
      help: 'Connectors by status',
      labelNames: ['status'],
      registers: [registry],
    }),
    jobsStuck: new client.Gauge({
      name: 'dnb_jobs_stuck',
      help: 'Background jobs of this copy that have been running for more than 15 minutes',
      registers: [registry],
    }),
    streams: new client.Gauge({
      name: 'dnb_streams_open',
      help: 'Connections to apps that are open through this copy (web, SSH, databases, Kubernetes)',
      registers: [registry],
    }),
    streamsRefused: new client.Counter({
      name: 'dnb_streams_refused_total',
      help: 'Connections to apps refused because too many were open, by the limit that was reached',
      labelNames: ['limit'],
      registers: [registry],
    }),
    appPools: new client.Gauge({
      name: 'dnb_app_connection_pools',
      help: 'Connection pools to apps in this copy: one for each app and person or agent',
      registers: [registry],
    }),
    appConnections: new client.Gauge({
      name: 'dnb_app_connections',
      help: 'Connections to apps in this copy, and requests that wait for one',
      labelNames: ['state'],
      registers: [registry],
    }),
    connectorGroupsDown: new client.Gauge({
      name: 'dnb_connector_groups_down',
      help: 'Connector groups with published apps and no working connector',
      registers: [registry],
    }),
    tunnelRequests: new client.Counter({
      name: 'dnb_tunnel_requests_total',
      help: 'Requests proxied through connectors',
      labelNames: ['result'],
      registers: [registry],
    }),
    auditSinkDeliveries: new client.Counter({
      name: 'dnb_audit_sink_deliveries_total',
      help: 'Audit stream batches delivered to external sinks',
      labelNames: ['result'],
      registers: [registry],
    }),
    auditSinksFailing: new client.Gauge({
      name: 'dnb_audit_sinks_failing',
      help: 'SIEM destinations whose last delivery failed (switched-off ones not counted)',
      registers: [registry],
    }),
    emails: new client.Counter({
      name: 'dnb_emails_total',
      help: 'Emails handed to the mail server, by kind (test, invite, alert, account)',
      labelNames: ['kind', 'result'],
      registers: [registry],
    }),
    chatMessages: new client.Counter({
      name: 'dnb_chat_messages_total',
      help: 'Alerts posted to Slack and Teams webhooks',
      labelNames: ['kind', 'result'],
      registers: [registry],
    }),
    // Not registered up front: an unset gauge still exports 0, which would read as "never backed up" and fire
    // DNBBackupMissing on installs that don't monitor backups. updateBackupMetrics registers them on first use.
    backupLastSuccess: new client.Gauge({
      name: 'dnb_backup_last_success_timestamp_seconds',
      help: 'Finish time of the last successful database backup (0 = never); only when backup monitoring is on',
      registers: [],
    }),
    backupLastRunOk: new client.Gauge({
      name: 'dnb_backup_last_run_ok',
      help: '1 if the most recent database backup succeeded, 0 if it failed or none ran',
      registers: [],
    }),
    backupMaxAge: new client.Gauge({
      name: 'dnb_backup_max_age_seconds',
      help: 'How old the last successful backup may be; only exported when backup monitoring is on',
      registers: [],
    }),
    knownVulnerabilities: new client.Gauge({
      name: 'dnb_known_vulnerabilities',
      help: 'Advisories in the release file that apply to the running version',
      registers: [registry],
    }),
    buildInfo: new client.Gauge({
      name: 'dnb_build_info',
      help: 'Always 1; the version of this replica is the label',
      labelNames: ['version'],
      registers: [registry],
    }),
    breakGlassSignIns: new client.Counter({
      name: 'dnb_break_glass_sign_ins_total',
      help: 'Emergency (break-glass) sign-in attempts',
      labelNames: ['result'],
      registers: [registry],
    }),
    emergencyAccess: new client.Counter({
      name: 'dnb_emergency_access_total',
      help: 'App access granted under emergency mode, by how (relaxed_device or break_glass)',
      labelNames: ['via'],
      registers: [registry],
    }),
    emergencyModeApps: new client.Gauge({
      name: 'dnb_emergency_mode_apps',
      help: 'Applications currently in emergency mode (relaxed device checks)',
      registers: [registry],
    }),
    databaseUp: new client.Gauge({
      name: 'dnb_database_up',
      help: '1 if this API replica reached the database at the last scrape (3 s timeout), else 0',
      registers: [registry],
    }),
    auditEvents: new client.Counter({
      name: 'dnb_audit_events_total',
      help: 'Audit events written',
      labelNames: ['action', 'result'],
      registers: [registry],
    }),
  };
  // A counter that appears with its first event already counts 1: Prometheus sees no increase, and an alert on "an emergency
  // account signed in" would miss exactly the first one. So these start at 0.
  for (const result of ['success', 'failure']) {
    m.breakGlassSignIns.inc({ result }, 0);
    m.auditSinkDeliveries.inc({ result }, 0);
  }
  return m;
}
export type Metrics = ReturnType<typeof createMetrics>;
