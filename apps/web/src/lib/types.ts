import type { Decision, DecisionOutcome, Policy, PolicyObligations, PostureCheckResult, ReasonCode, PolicyTemplate, ParseResult, PostureProfile, SensitivityGuardrails, DeviceHealth } from '@dnb/policy';
import type { AppType, AuthStrength, ConnectorStatus, PostureStatus, Sensitivity } from '@dnb/shared';

export type { Decision, DecisionOutcome, Policy, PolicyObligations, PostureCheckResult, ReasonCode, PolicyTemplate, ParseResult, PostureProfile, SensitivityGuardrails, AppType, AuthStrength, ConnectorStatus, PostureStatus, Sensitivity };

export interface SessionUser {
  id: string; email: string; displayName: string; roles: string[]; permissions: string[];
  authStrength: AuthStrength; sessionStartedAt: string;
  /** MFA only because an administrator said so about the provider: not enough for sensitive changes. */
  mfaVouched?: boolean;
  /** Signed in with a break-glass (emergency) account. */
  breakGlass?: boolean;
}
export interface EmergencyAccount { id: string; account: string; label: string | null; createdAt: string; sealedAt: string | null; lastUsedAt: string | null; locked: boolean; resealRequired: boolean }
export interface EmergencySession { id: string; accountId: string; account: string; label: string | null; startedAt: string; expiresAt: string; ip: string | null }
export interface EmergencyCredentials { id: string; label: string | null; organization: string; account: string; password: string; totpSecret: string; otpauthUri: string; sessionMinutes: number }
export interface EmergencyStatus { activeSessions: EmergencySession[]; resealRequired: { id: string; account: string; label: string | null; lastUsedAt: string | null }[]; currentSessionIsEmergency: boolean; emergencyApps?: EmergencyApp[] }
export interface EmergencyApp { id: string; name: string; until: string; reason: string | null; startedBy: string | null }
/** Per-app emergency mode (GET /api/apps/:id/emergency). */
export interface AppEmergency { eligible: boolean; active: boolean; until: string | null; reason: string | null; startedAt: string | null; startedBy: string | null }
export interface SessionInfo {
  csrfToken: string; demoMode: boolean; tenant: { id: string; name: string; slug: string } | null;
  user: SessionUser | null; mfaPending: boolean; isAdmin: boolean;
  /** e.g. "https://{alias}.apps.example.com/" — every app has its own origin. */
  appUrlTemplate?: string;
}
export interface Providers {
  local: boolean; providers: { id: string; name: string; kind: string; startUrl: string }[];
  organization?: { name: string; slug: string }; organizationRequired?: boolean; organizationNotFound?: boolean; suspended?: boolean;
}

export interface PublicDecision { outcome: DecisionOutcome; code: ReasonCode; reasons: string[]; remediation: string[]; obligations: PolicyObligations }

export interface PortalMe {
  user: { id: string; email: string; displayName: string; groups: string[]; authStrength: AuthStrength };
  device: { id: string; name: string; osType: string; osVersion: string; managed: boolean; posture: PostureStatus; failedChecks: string[]; lastCheckinAt: string | null; checks: PostureCheckResult[] } | null;
  requiredActions: { kind: string; title: string; description: string }[];
  /** After a sign-in without a second factor: how this person can verify. */
  verifyWith?: 'sign_in' | 'passkey' | 'setup' | 'sso';
  demoCountry?: string | null;
  /** Sign-in reset recently: high and critical apps closed until then. */
  recoveryUntil?: string | null;
  /** Who to ask when access is denied (Settings → Support contact). */
  supportContact?: string;
}
export type PortalAppStatus = 'available' | 'action_required' | 'unavailable' | 'denied';
export interface PortalApp {
  id: string; name: string; description: string; icon: string; appType: AppType; sensitivity: Sensitivity; environment: string; alias: string;
  entitled: boolean; status: PortalAppStatus; decision: PublicDecision;
  /** Just-in-time access: the app takes requests (up to maxMinutes); the person's open request or temporary access. */
  requests?: { maxMinutes: number } | null;
  /** An MCP server: agents only. */
  agentsOnly?: boolean;
  request?: { id: string; status: 'pending' | 'approved'; minutes: number; expiresAt: string | null } | null;
}
/** Native apps: first `start` (run dnb connect; no session yet), then, through dnb's link, the `code` to type into it. */
export type Launch = { kind: 'web'; url: string }
  | { kind: Exclude<AppType, 'web'>; step: 'start'; command: string; usage: string; localPort: number; demoCommand?: string }
  | { kind: Exclude<AppType, 'web'>; step: 'code'; code: string; usage: string; localPort: number; expiresInSeconds: number };
export interface AccessResult { sessionId?: string; decision: PublicDecision; launch: Launch }
export interface PortalSession { id: string; outcome: string; created_at: string; expires_at: string; terminated_at: string | null; termination_reason: string | null; app_name: string; app_id: string }

export interface DeviceRow {
  id: string; name: string; ownership: 'corporate' | 'personal'; managed: boolean; os_type: string; os_version: string; disk_encrypted: boolean; edr_running: boolean;
  firewall_enabled: boolean; posture_status: PostureStatus; failed_checks: string[]; last_checkin_at: string | null; created_at: string; cert_fingerprint?: string | null;
  user_id?: string; user_email?: string; user_name?: string; current?: boolean; lost_at?: string | null;
}
export interface PostureResult { status: PostureStatus; checks: PostureCheckResult[]; failed: string[] }
export interface DeviceDetail extends DeviceRow {
  history: { id: string; status: PostureStatus; checks: PostureCheckResult[]; created_at: string }[];
  cert_not_after?: string | null; cert_last_seen_at?: string | null; serial_number?: string | null; hostname?: string | null;
  mdm_compliant?: boolean | null; mdm_source?: string | null; mdm_updated_at?: string | null; mdm_serial?: string | null;
  health?: DeviceHealth | null;
}

export interface UserRow {
  id: string; email: string; display_name: string; status: 'invited' | 'active' | 'disabled'; mfa_enrolled: boolean; last_login_at: string | null; created_at: string;
  idp_id: string | null; groups: { id: string; name: string }[]; roles: string[]; device_count: number;
}
export interface UserDetail {
  id: string; email: string; display_name: string; status: UserRow['status']; mfa_enrolled: boolean; last_login_at: string | null; created_at: string; idp_id: string | null;
  failed_logins: number; locked_until: string | null; recovery_until?: string | null; local_password?: boolean; groups: { id: string; name: string; source: string }[]; roles: string[];
  devices: { id: string; name: string; os_type: string; os_version: string; managed: boolean; posture_status: PostureStatus; last_checkin_at: string | null; lost_at?: string | null }[];
  sessions: { id: string; outcome: string; created_at: string; terminated_at: string | null; app_name: string }[];
  passkeys?: { id: string; name: string; device_type: string | null; backed_up: boolean; created_at: string; last_used_at: string | null }[];
  risk: { id: string; kind: string; severity: string; description: string; created_at: string }[];
}
export interface GroupRow { id: string; name: string; description: string; source: string; created_at: string; member_count: number }
export interface GroupDetail { id: string; name: string; description: string; source: string; created_at: string; members: { id: string; email: string; display_name: string; status: string; source: string }[] }
export interface RoleRow { key: string; name: string; description: string; permissions: string[]; user_count: number }

export interface AppRow {
  id: string; name: string; description: string; app_type: AppType; environment: string; protocol: string; internal_host: string; internal_port: number; public_alias: string;
  sensitivity: Sensitivity; connector_group_id: string | null; status: 'draft' | 'published' | 'decommissioned'; health_status: string | null; last_health_check_at: string | null;
  icon: string; owner_user_id: string | null; secret_version: number; created_at: string; updated_at: string; owner_name: string | null; owner_email: string | null;
  connector_group_name: string | null; healthy_connectors?: number;
  requests_enabled?: boolean; request_max_minutes?: number;
  /** An MCP server: agents only, each tool call checked. */
  mcp?: boolean; mcp_path?: string;
}
export interface AppDetail extends AppRow {
  connectors: { id: string; name: string; status: ConnectorStatus; last_heartbeat_at: string | null; version: string | null }[];
  connectorHealthy: boolean;
  policies: { id: string; name: string; effect: 'allow' | 'deny'; mode: 'enforce' | 'monitor'; enabled: boolean; summary: string }[];
  pendingPolicyRequests: { id: string; name: string; description: string; created_by: string | null; requestedBy?: string | null; created_at: string; summary?: string }[];
  /** What this organization's guardrails add for the app's sensitivity; null: guardrails are off. */
  guardrail?: NonNullable<SensitivityGuardrails[string]> | null;
  canEdit: boolean; launchUrl: string | null;
}
export interface AppAccess { items: { userId: string; email: string; displayName: string; viaPolicies: { id: string; name: string }[]; sometimesDeniedBy?: { id: string; name: string }[]; conditional: boolean }[]; note: string }

export type GroupHealth = 'healthy' | 'degraded' | 'offline' | 'no_connectors';
export interface ConnectorLite { id: string; name: string; status: ConnectorStatus; version: string | null; hostname: string | null; last_heartbeat_at: string | null; metrics: Record<string, unknown> | null }
export interface ConnectorGroup {
  id: string; name: string; description: string; location: string; created_at: string; enroll_token_expires_at: string | null;
  connectors: ConnectorLite[]; app_count: number; health: GroupHealth;
}
export interface EnrollmentToken { token: string; expiresInMinutes: number; maxRegistrations: number; docker: string; kubernetes: string; helm: string; local: string; networkRequirements: string[] }

export interface PolicyItem extends Policy { requestedBy?: string | null; status: 'active' | 'requested' | 'rejected'; version: number; createdBy?: string | null; createdAt?: string; updatedAt?: string; summary: string }
export type PolicyDraft = Omit<Policy, 'id'>;
export interface ParseResponse extends ParseResult { summary: string | null }
export interface SimulateResponse { decision: Decision; explanation: string; riskScore: number; granted: boolean }
export interface ImpactResponse { evaluated: number; gained: number; lost: number; changed: number; changes: { userId: string; email: string; appId: string; app: string; before: DecisionOutcome; after: DecisionOutcome; reason: string }[]; assumptions: string; truncated?: boolean }

export interface AccessSessionRow {
  id: string; outcome: string; created_at: string; last_activity_at: string | null; expires_at: string; terminated_at: string | null; terminated_by: string | null; termination_reason: string | null;
  source_ip: string | null; obligations: PolicyObligations | null; user_id: string; user_kind?: string; user_email: string; app_id: string; app_name: string; sensitivity: Sensitivity; device_name: string | null; posture_status: PostureStatus | null;
}
export interface AuditEvent {
  seq: string | number; id: string; occurred_at: string; actor_type: string; actor_id: string | null; actor_label: string | null; action: string; target_type: string | null; target_id: string | null;
  target_label: string | null; result: 'success' | 'failure' | 'denied' | 'info'; source_ip: string | null; device_id: string | null; request_id: string | null; reason: string | null;
  details: Record<string, unknown> | null; risk_context: Record<string, unknown> | null; hash: string;
}
export interface RiskSignal {
  id: string; user_id: string | null; device_id: string | null; kind: string; severity: 'low' | 'medium' | 'high' | 'critical'; description: string; source: string;
  status: 'open' | 'resolved'; created_at: string; resolved_at: string | null; user_kind?: string; user_email: string | null; device_name: string | null;
}
export interface TenantSettings { guardrails: SensitivityGuardrails; posture: PostureProfile; enforceGuardrails: boolean; supportContact: string; localLoginEnabled: boolean; recoveryCooloffHours?: number }
export interface SettingsResponse { tenant: { name: string; slug: string }; settings: TenantSettings; mtlsConfigured?: boolean; session: { ttlMinutes: number; idleMinutes: number; accessSessionMinutes: number } }
export interface Overview {
  counts: { users: number; apps: number; published: number; policies: number; activeSessions: number; openRisks: number };
  connectors: Record<string, number>; devices: Record<string, number>;
  decisions: { hour: string; allowed: number; denied: number }[];
  topDenials: { code: string | null; n: number }[];
  recent: { id: string; occurred_at: string; action: string; actor_label: string | null; target_label: string | null; result: string; reason: string | null }[];
  unhealthyApps: { id: string; name: string }[];
  /** Super admins only, and only when the installation monitors backups (DNB_BACKUP_MAX_AGE_HOURS). */
  backup?: BackupStatus | null;
  /** Super admins only. */
  updates?: UpdateStatus | null;
}
export interface Advisory { id: string; severity: 'low' | 'medium' | 'high' | 'critical'; summary: string; fixed?: string; action?: string }
export interface UpdateStatus {
  version: string; latest: string | null; newer: { version: string; date: string; notes: string[] }[]; supported: boolean | null; advisories: Advisory[];
  information: { generatedAt: string; ageDays: number; stale: boolean } | null; automatic: boolean; lastCheck: { at: string; error: string | null } | null;
}
export interface BackupStatus { maxAgeHours: number; lastSuccessAt: string | null; lastRun: { finishedAt: string; ok: boolean; error: string | null } | null; stale: boolean }
export interface OnboardingStep { key: string; title: string; description: string; href: string; help: string; status: 'todo' | 'complete' | 'skipped'; automatic: boolean }
export interface Onboarding { steps: OnboardingStep[]; completed: number; total: number; percent: number; nextStep: string | null; organization: { name: string; domain: string | null } | null }
export interface IdpRow {
  id: string; name: string; kind: 'oidc' | 'saml' | 'local'; enabled: boolean; issuer_url: string | null; client_id: string | null; has_client_secret: boolean; scopes: string;
  claim_mappings: Record<string, string>; group_mappings: { claim: string; groupId: string }[]; last_test_at: string | null; last_test_result: { ok?: boolean; error?: string; email?: string; groups?: string[]; mappedGroups?: string[]; authStrength?: string; note?: string; [k: string]: unknown } | null;
  created_at: string; updated_at: string; redirectUri?: string;
  saml_sso_url?: string | null; saml_idp_entity_id?: string | null; has_saml_cert?: boolean; trust_email_for_linking?: boolean; trust_mfa?: boolean; allowed_domains?: string[];
  acsUrl?: string; spEntityId?: string; spMetadataUrl?: string;
}
export type DiscoverResponse = { ok: true; issuer: string; authorizationEndpoint: string; tokenEndpoint: string; jwksUri: string; algorithms: string[]; redirectUri: string } | { ok: false; message: string };
