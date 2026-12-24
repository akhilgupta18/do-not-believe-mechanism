import type { AppType, AuthStrength, DecisionOutcome, PostureStatus, ReasonCode, Sensitivity } from './types';

export type Tone = 'neutral' | 'success' | 'warning' | 'danger' | 'info' | 'accent';

/** Plain-language labels for decision outcomes. */
export const OUTCOME_LABEL: Record<DecisionOutcome, string> = {
  ALLOW: 'Allowed',
  ALLOW_READ_ONLY: 'Allowed (read-only)',
  BROWSER_ISOLATION: 'Allowed in isolated browser',
  REQUIRE_MFA: 'MFA required',
  REQUIRE_STEP_UP: 'Security key required',
  REQUIRE_MANAGED_DEVICE: 'Managed device required',
  DENY: 'Denied',
};
export const OUTCOME_TONE: Record<DecisionOutcome, Tone> = {
  ALLOW: 'success', ALLOW_READ_ONLY: 'success', BROWSER_ISOLATION: 'info',
  REQUIRE_MFA: 'warning', REQUIRE_STEP_UP: 'warning', REQUIRE_MANAGED_DEVICE: 'warning', DENY: 'danger',
};
export const outcomeLabel = (o: string | null | undefined) => (o && o in OUTCOME_LABEL ? OUTCOME_LABEL[o as DecisionOutcome] : o ?? '—');
export const outcomeTone = (o: string | null | undefined): Tone => (o && o in OUTCOME_TONE ? OUTCOME_TONE[o as DecisionOutcome] : 'neutral');

/** Plain-language labels for decision reason codes (used for "top denial reasons"). */
export const REASON_LABEL: Record<ReasonCode, string> = {
  APP_NOT_PUBLISHED: 'App is not published',
  USER_DISABLED: 'User account disabled',
  RECENT_RECOVERY: 'Sign-in reset recently (waiting period)',
  CONNECTOR_UNAVAILABLE: 'No healthy connector to reach the app',
  NOT_ENTITLED: 'No policy grants access',
  EXPLICIT_DENY: 'Blocked by a deny policy',
  MFA_REQUIRED: 'Needed MFA',
  STEP_UP_REQUIRED: 'Needed a security key (phishing-resistant MFA)',
  DEVICE_NOT_REGISTERED: 'Device not registered',
  DEVICE_UNMANAGED: 'Device not managed by IT',
  DEVICE_POSTURE_FAILED: 'Device failed security checks',
  LOCATION_BLOCKED: 'Connecting from a blocked location',
  OUTSIDE_TIME_WINDOW: 'Outside allowed hours',
  RISK_TOO_HIGH: 'User risk too high',
  SESSION_TOO_OLD: 'Sign-in too old — re-authentication needed',
  SENSITIVITY_GUARDRAIL: 'Tenant guardrail for app sensitivity',
  ALLOWED: 'Allowed',
  AGENT_DISABLED: 'Agent disabled',
  AGENTS_SUSPENDED: 'Agent kill switch is on',
  API_NOT_ALLOWED: 'Outside the agent\'s allowed API surface',
  IP_NOT_ALLOWED: 'Agent called from a disallowed network',
  DELEGATION_REQUIRED: 'Agent needs a user\'s delegation',
  DELEGATION_SCOPE: 'Outside what the user delegated',
  DELEGATOR_INACTIVE: 'Delegating user is no longer active',
  DELEGATOR_NOT_ENTITLED: 'Delegating user lacks this access',
  EMERGENCY_ONLY: 'Emergency account outside emergency mode',
};
export const reasonLabel = (c: string | null | undefined) => (c && c in REASON_LABEL ? REASON_LABEL[c as ReasonCode] : c ?? 'Unknown reason');

export const POSTURE_LABEL: Record<PostureStatus, string> = { healthy: 'Healthy', warning: 'Warning', blocked: 'Blocked', unknown: 'Unknown' };
export const POSTURE_TONE: Record<PostureStatus, Tone> = { healthy: 'success', warning: 'warning', blocked: 'danger', unknown: 'neutral' };

export const POSTURE_CHECK_LABEL: Record<string, string> = {
  known_os: 'Operating system identified',
  managed: 'Managed by your organization (MDM)',
  disk_encryption: 'Disk encryption',
  edr: 'Endpoint protection (EDR)',
  firewall: 'Firewall',
  os_version: 'Operating system up to date',
  checkin_fresh: 'Recent check-in',
  device_certificate: 'Device certificate (cryptographic identity)',
  mdm_compliant: 'Device management (MDM) compliance',
  security_updates: 'Security updates',
  restart: 'Restarted after updates',
  screen_lock: 'Screen lock',
  local_admins: 'Administrator accounts',
  app_protection: 'Application protection',
  secure_boot: 'Secure Boot',
  required_software: 'Required software',
  forbidden_software: 'Forbidden software',
  known_bad_files: 'Known-bad files',
  startup_entries: 'New startup entries',
};
export const postureCheckLabel = (id: string) => POSTURE_CHECK_LABEL[id] ?? id;

export const AUTH_STRENGTH_LABEL: Record<AuthStrength, string> = {
  none: 'Not signed in', password: 'Password only', mfa: 'MFA', phishing_resistant: 'Security key',
};
export const AUTH_STRENGTH_TONE: Record<AuthStrength, Tone> = { none: 'danger', password: 'warning', mfa: 'success', phishing_resistant: 'success' };

export const APP_TYPE_LABEL: Record<AppType, string> = {
  web: 'Web app', ssh: 'SSH server', tcp: 'TCP service', database: 'Database', kubernetes: 'Kubernetes API', generic: 'Other / generic',
};
export const APP_TYPE_DESCRIPTION: Record<AppType, string> = {
  web: 'Browser-based internal tools such as wikis, dashboards or admin panels. Users open them from the portal — no client needed.',
  ssh: 'Shell access to servers and bastion hosts. Users connect through the dnb client with short-lived, policy-checked sessions.',
  tcp: 'Any TCP service (RDP, custom protocols). Tunnelled through the connector to a local port.',
  database: 'PostgreSQL, MySQL and other databases. Grant time-bound access without exposing the database to the network.',
  kubernetes: 'Kubernetes API servers. Engineers reach the cluster API without a VPN.',
  generic: 'Anything else reachable by host and port from the connector.',
};
export const DEFAULT_PORT: Record<AppType, number> = { web: 443, ssh: 22, tcp: 443, database: 5432, kubernetes: 443, generic: 443 };

export const SENSITIVITY_LABEL: Record<Sensitivity, string> = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
export const SENSITIVITY_TONE: Record<Sensitivity, Tone> = { low: 'neutral', medium: 'info', high: 'warning', critical: 'danger' };

export const APP_STATUS_TONE: Record<string, Tone> = { draft: 'neutral', published: 'success', decommissioned: 'danger' };
export const CONNECTOR_STATUS_TONE: Record<string, Tone> = { healthy: 'success', degraded: 'warning', offline: 'danger', pending: 'info', no_connectors: 'neutral' };
export const CONNECTOR_STATUS_LABEL: Record<string, string> = { healthy: 'Healthy', degraded: 'Degraded', offline: 'Offline', pending: 'Pending', no_connectors: 'No connectors' };

export const PORTAL_STATUS: Record<string, { label: string; tone: Tone }> = {
  available: { label: 'Available', tone: 'success' },
  action_required: { label: 'Action required', tone: 'warning' },
  unavailable: { label: 'Unavailable', tone: 'neutral' },
  denied: { label: 'Denied', tone: 'danger' },
};

export const RESULT_TONE: Record<string, Tone> = { success: 'success', failure: 'danger', denied: 'warning', info: 'info' };

export const ROLE_LABEL: Record<string, string> = {
  super_admin: 'Super admin', security_admin: 'Security admin', app_owner: 'Application owner', auditor: 'Auditor', user: 'User',
};
export const ROLE_DESCRIPTION: Record<string, string> = {
  super_admin: 'Full control, including tenant settings and granting super admin.',
  security_admin: 'Manage users, apps, connectors, policies, devices and identity providers.',
  app_owner: 'Register and manage owned apps, request policies, review access logs for owned apps.',
  auditor: 'Read-only access to configuration and audit logs.',
  user: 'Use the portal to access permitted applications.',
};

/** Audit action → plain-language label. Unknown actions fall back to a prettified form. */
export const AUDIT_ACTION_LABEL: Record<string, string> = {
  'auth.login': 'Signed in',
  'auth.logout': 'Signed out',
  'auth.mfa_challenge': 'MFA challenge',
  'auth.break_glass': 'Emergency sign-in',
  'auth.step_up': 'Stepped up with security key',
  'access.allowed': 'Access allowed',
  'access.denied': 'Access denied',
  'access.challenge': 'Access challenged',
  'session.started': 'App session started',
  'session.terminated': 'App session ended',
  'user.invited': 'User invited',
  'user.invite_emailed': 'Invitation emailed',
  'user.invite_renewed': 'Invitation renewed',
  'user.locked': 'Account locked',
  'user.idp_linked': 'Account linked to single sign-on',
  'user.invite_accepted': 'Invitation accepted',
  'user.updated': 'User updated',
  'user.disabled': 'User disabled',
  'user.deleted': 'User deleted',
  'user.roles_changed': 'Roles changed',
  'user.sessions_revoked': 'Sessions revoked',
  'group.created': 'Group created',
  'group.updated': 'Group updated',
  'group.deleted': 'Group deleted',
  'group.members_added': 'Group members added',
  'group.member_removed': 'Group member removed',
  'device.registered': 'Device registered',
  'device.updated': 'Device updated',
  'device.revoked': 'Device revoked',
  'device.removed': 'Device removed',
  'device.bound': 'Demo device bound',
  'device.posture_changed': 'Device posture changed',
  'device.known_bad_file': 'Known-bad file found',
  'device.startup_entry_added': 'New startup entry on a device',
  'device.startup_record_renewed': 'Startup record of a device started over',
  'startup_entry.approved': 'Startup entry approved',
  'startup_entry.approval_removed': 'Startup entry approval removed',
  'bad_files.added': 'Known-bad files added',
  'bad_files.removed': 'Known-bad file removed',
  'app.created': 'App registered',
  'app.updated': 'App updated',
  'app.published': 'App published',
  'app.decommissioned': 'App decommissioned',
  'app.secret_rotated': 'Signing secret rotated',
  'app.connectivity_tested': 'Connectivity tested',
  'connector.registered': 'Connector registered',
  'connector.healthy': 'Connector healthy',
  'connector.degraded': 'Connector degraded',
  'connector.offline': 'Connector offline',
  'connector.heartbeat_failed': 'Connector offline',
  'connector.revoked': 'Connector revoked',
  'connector.enrollment_token_issued': 'Enrollment token issued',
  'connector_group.created': 'Connector group created',
  'connector_group.deleted': 'Connector group deleted',
  'app.emergency_eligibility_changed': 'Emergency mode eligibility changed',
  'app.emergency_mode_started': 'Emergency mode turned on',
  'app.emergency_mode_extended': 'Emergency mode extended',
  'app.emergency_mode_ended': 'Emergency mode ended',
  'app.emergency_mode_expired': 'Emergency mode expired',
  'policy.created': 'Policy created',
  'policy.updated': 'Policy updated',
  'policy.deleted': 'Policy deleted',
  'policy.requested': 'Policy requested',
  'policy.approved': 'Policy request approved',
  'policy.rejected': 'Policy request rejected',
  'policy.simulated': 'Policy simulated',
  'policy.monitor_mismatch': 'Monitor-mode policy would differ',
  'risk.raised': 'Risk signal raised',
  'risk.resolved': 'Risk signal resolved',
  'idp.created': 'Identity provider added',
  'idp.updated': 'Identity provider updated',
  'idp.enabled': 'Identity provider enabled',
  'idp.disabled': 'Identity provider disabled',
  'idp.deleted': 'Identity provider deleted',
  'idp.test_login': 'Identity provider test login',
  'admin.setting_changed': 'Settings changed',
  'audit.reviewed': 'Audit log reviewed',
  'audit.exported': 'Audit log exported',
  'email.settings_changed': 'Mail server changed',
  'email.settings_removed': 'Mail server removed',
  'email.test_sent': 'Test email sent',
  'settings.protection_loosened': 'Protection loosened', 'user.mfa_setup_link_used': 'Setup link used',
  'alerts.settings_changed': 'Alerts changed',
  'alerts.channel_created': 'Alert channel added',
  'alerts.channel_changed': 'Alert channel changed',
  'audit.sink_redirected': 'SIEM destination redirected',
  'device.old_certificate_used': 'Replaced device certificate used again',
  'connector.old_credential_used': 'Replaced connector credential used again',
  'alerts.channel_deleted': 'Alert channel removed',
  'alerts.channel_tested': 'Test message sent',
  'alerts.delivery_failing': 'Alerts could not be sent',
  'alerts.delivery_recovered': 'Alerts are sent again',
  'system.vulnerable_version': 'Known vulnerability in the running version',
  'system.releases_imported': 'Release information imported',
  'backup.failed': 'Database backup failed',
  'backup.overdue': 'No recent database backup',
  'backup.recovered': 'Database backups work again',
  'onboarding.step_updated': 'Onboarding step updated',
};
export function auditActionLabel(a: string): string {
  if (AUDIT_ACTION_LABEL[a]) return AUDIT_ACTION_LABEL[a]!;
  const s = a.replace(/[._]/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export const AUDIT_ACTION_PREFIXES = [
  { value: '', label: 'All actions' },
  { value: 'auth.', label: 'Sign-in & MFA' },
  { value: 'access.', label: 'Access decisions' },
  { value: 'access_request.', label: 'Access requests' },
  { value: 'session.', label: 'App sessions' },
  { value: 'identity_check.', label: 'Identity checks' },
  { value: 'user.', label: 'Users' },
  { value: 'group.', label: 'Groups' },
  { value: 'device.', label: 'Devices' },
  { value: 'app.', label: 'Applications' },
  { value: 'connector', label: 'Connectors' },
  { value: 'policy.', label: 'Policies' },
  { value: 'risk.', label: 'Risk' },
  { value: 'idp.', label: 'Identity providers' },
  { value: 'admin.', label: 'Settings' },
  { value: 'audit.', label: 'Audit' },
  { value: 'agent.', label: 'AI agents' },
  { value: 'passkey.', label: 'Passkeys' },
  { value: 'scim.', label: 'Provisioning (SCIM)' },
  { value: 'integration.', label: 'MDM & EDR integrations' },
  { value: 'tunnel.', label: 'TCP tunnels' },
  { value: 'break_glass.', label: 'Emergency accounts' },
  { value: 'tenant.', label: 'Organization' },
  { value: 'settings.', label: 'Loosened protections' },
  { value: 'alert', label: 'Alerts' },
  { value: 'email.', label: 'Email' },
  { value: 'backup.', label: 'Backups' },
  { value: 'startup_entry.', label: 'Startup entries' },
  { value: 'bad_files.', label: 'Known-bad files' },
];

export const DEVICE_REQ_LABEL: Record<string, string> = {
  any: 'Any device', registered: 'Registered device', healthy_or_warning: 'Compliant device (healthy or warning)', healthy: 'Healthy device',
};

/** Glossary used by tooltips on jargon. */
export const GLOSSARY = {
  posture: 'Device posture is the security state of a device — disk encryption, endpoint protection, OS version and how recently it checked in. Policies can require a healthy posture.',
  connectorGroup: 'A connector group is a set of connectors deployed in the same private network. Apps are assigned to a group; any healthy connector in the group can reach them. Run 2+ connectors per group for high availability.',
  monitorMode: 'Monitor mode evaluates the policy and logs what it would have decided, without enforcing it. Use it to pilot a change safely before switching to enforce.',
  sensitivity: 'Sensitivity tiers apply tenant-wide guardrails (minimum MFA, device trust, risk) on top of every policy for apps in that tier.',
  authStrength: 'How strongly you proved who you are in this session: password only, MFA, or a phishing-resistant security key.',
  riskScore: 'A 0–100 score combining open risk signals for the user and device. Higher is riskier.',
  browserIsolation: 'The app is rendered in a remote isolated browser, so no data lands on an untrusted device.',
  enrollmentToken: 'A short-lived token each connector exchanges for its own credential. It expires after 1 hour and works for a limited number of connectors.',
  guardrails: 'Guardrails are minimum requirements enforced for every app in a sensitivity tier, regardless of what individual policies allow.',
};
