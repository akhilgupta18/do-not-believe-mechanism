# Architecture

> Source of truth for design decisions. When code and this document disagree, fix one of them in the same change.

## 1. Goals and principles

The platform gives people access to **individual private applications**, never to networks. Every request is authenticated, authorised against explicit policy using identity, device and context signals, and recorded in a tamper-evident audit log.

Principles, in priority order: secure by default → explainable decisions → simple to onboard → observable → boring technology.

- **Default deny.** Nothing is reachable until an allow policy covers it. Publishing an app without a policy shows a warning, not an open door.
- **No inbound exposure.** Private apps are reached through connectors that only make outbound HTTPS connections.
- **Continuous verification.** Policy is evaluated when a session starts and re-evaluated during the session (every 30 s per session and action, and immediately after any device or risk change, since the cache is keyed by session).
- **Explain everything.** Every decision carries plain-language reasons and remediation steps. Admins also get a full evaluation trace.

## 2. System context

```
 ┌────────────┐   HTTPS (cookies, CSRF)  ┌───────────────────────────────────────────┐
 │  Browser   │ ───────────────────────▶ │            Control plane (apps/api)        │
 │ console +  │                          │ ┌────────────┐ ┌──────────┐ ┌───────────┐ │
 │  portal    │ ◀─ <alias>.<apps domain> │ │ Admin API  │ │ Policy   │ │ Access    │ │
 └────────────┘   (identity-aware proxy) │ │ + portal   │ │ Decision │ │ broker /  │ │
                                         │ │ API        │ │ Point    │ │ PEP       │ │
 ┌────────────┐   OIDC (code+PKCE)       │ └────────────┘ └──────────┘ └─────┬─────┘ │
 │ IdP (Okta, │ ◀──────────────────────▶ │ ┌────────────┐ ┌──────────┐ ┌─────▼─────┐ │
 │ Entra, …)  │                          │ │ Audit log  │ │ Jobs     │ │ Tunnel hub│ │
 └────────────┘                          │ │ (hash-     │ │ (health, │ │ (per-group│ │
                                         │ │  chained)  │ │ sessions)│ │  queues)  │ │
 ┌────────────┐  bearer, check-in        │ └────────────┘ └──────────┘ └─────▲─────┘ │
 │Device agent│ ───────────────────────▶ │            PostgreSQL               │      │
 └────────────┘                          └─────────────────────────────────────┼──────┘
                                                                outbound HTTPS │ long-poll
                                         ┌─────────────────────────────────────┴──────┐
                                         │ Private network: connector (apps/connector) │
                                         │   └──▶ wiki:443   gitlab:443   db:5432 …    │
                                         └────────────────────────────────────────────┘
```

## 3. Components

| Component | Location | Responsibility |
|---|---|---|
| Policy engine (PDP) | `packages/policy` | Pure, dependency-free evaluator: RBAC + ABAC, sensitivity guardrails, deny requirements, obligations, monitor mode, explanations. Also posture evaluation and the natural-language policy translator. |
| Shared model | `packages/shared` | Domain types, role → permission matrix, error codes. |
| Control plane | `apps/api` | REST API (Fastify), authentication (local IdP + TOTP, OIDC), RBAC enforcement, audit, onboarding, metrics. |
| Access broker / PEP | `apps/api/src/routes/portal.ts` | `POST /api/portal/apps/:id/access` and the identity-aware reverse proxy on each app's own origin (`<alias>.<apps domain>`; `/a/<alias>/…` on the console only redirects there). Creates and terminates access sessions; injects signed identity headers. |
| Tunnel hub | `apps/api/src/services/tunnel.ts` | Queues jobs per connector group; hands each job to exactly one connector; only that connector may answer. |
| Connector | `apps/connector` | Outbound-only agent: registers with a one-time token, heartbeats, long-polls for jobs, forwards to allowlisted app targets only. |
| Web console | `apps/web` | React admin console, application-owner views and the end-user portal. |
| Background jobs | `apps/api/src/services/jobs.ts` | Connector health sweep (marks offline and audits), access session expiry, gauges. |

## 4. Key flows

### 4.1 Sign-in
1. Local IdP: `POST /api/auth/login` checks the scrypt password hash, with lockout after 5 failures, which also raises a risk signal. If MFA is enrolled, the session is created in the `mfa_pending` state and accepts nothing except `POST /api/auth/mfa`.
2. TOTP verification **rotates the session token** (session fixation defence) and sets `auth_strength = mfa`.
3. **Passkeys (WebAuthn):** discoverable credentials with user verification required. A passkey is a complete phishing-resistant sign-in (`auth_strength = phishing_resistant`) and also serves as step-up. Adding or removing one requires an MFA-strength sign-in from the last 30 minutes. Challenges are single-use and stored server-side, and a non-increasing signature counter is refused and raises a `passkey_clone` risk signal.
4. OIDC: authorization code + PKCE (S256) + `state` + `nonce`, held in an AES-GCM-encrypted, 10-minute cookie. The `id_token` is checked against the IdP JWKS (RS*/PS256/ES*, never `none`/HS*), along with `iss`, `aud`, `exp` and `nonce`. `amr` maps to the auth strength. Users are provisioned just in time and IdP groups are synced through the group mappings.

### 4.1a SAML 2.0
SP-initiated sign-in (`/api/auth/saml/:id/start`) and the HTTP-POST ACS (`/api/auth/saml/acs`) use `@node-saml/node-saml`, configured strictly:
- signed assertions are required (signature wrapping is handled by the library's reference checks)
- the audience must be our SP entity ID, the IdP issuer is checked, and timestamps allow 60 s of skew
- InResponseTo is always validated against AuthnRequest IDs we issued, stored in Postgres and consumed once, so unsolicited and replayed responses fail
- the response must be posted by the browser that started the sign-in: `/start` sets a `__Host-dnb_saml` nonce cookie (SameSite=None) whose hash is stored with the request ID (login-CSRF defence)

RelayState carries only the provider ID. Whether a login is an admin test login is stored server-side with the request ID. Account resolution is shared with OIDC (`services/federation.ts`). Because SAML has no `email_verified`, linking existing accounts by email is a per-provider opt-in; new users may be created just in time. AuthnContextClassRef or a configured methods attribute determines MFA or phishing-resistant strength. SP metadata is served at `/api/auth/saml/:id/metadata`, and the wizard can parse IdP metadata.

### 4.1b Provisioning (SCIM 2.0)
`/scim/v2` implements RFC 7644 Users and Groups for Okta, Entra ID and others, authenticated with per-tenant bearer tokens (hashed and revocable). Provisioned users get only the `user` role. `active: false` disables the user and ends every portal, app and tunnel session immediately. SCIM memberships carry `source = 'scim'`, so OIDC sign-in group sync (which manages `source = 'idp'`) never removes them. The IdP's `externalId` is stored separately from the OIDC subject.

### 4.2 Access to a web application
```
User → POST /api/portal/apps/:id/access
  → build AccessContext (user+groups+roles, auth strength, session age, device posture from HttpOnly
    device cookie, country from trusted edge header, risk score from open risk signals,
    app sensitivity, connector health)
  → evaluate(policies, ctx, guardrails)             (packages/policy)
  → audit access.allowed | access.denied | access.challenge (with explanation + risk context)
  → allowed: insert access_sessions row + one-time 60 s launch code,
             return https://<alias>.<apps domain>/__dnb/start?code=…&next=…
  → denied:  403 envelope with plain reasons + remediation (never the internal trace)

Browser → https://<alias>.<apps domain>/__dnb/start?code=…   (the app's OWN origin)
  → exchange code (single use) for a host-only HttpOnly `dnb_app` cookie → redirect to next
Browser → https://<alias>.<apps domain>/path
  → resolve dnb_app → access session → still-valid portal session (revocation propagates)
  → re-evaluate (cached ≤30 s per session/action; device posture evaluated live)
  → deny → terminate session, audit, render HTML explanation page
    (a write refused by a read-only/isolated grant is refused without ending the session)
  → allow → strip platform cookies/headers, add X-DNB-* identity headers + HMAC signature
          → streaming data path (default): the broker speaks HTTP/1.1 to the app ITSELF over a
            flow-controlled tunnel stream (pooled keep-alive per app) → connector = TCP relay to
            the app's exact allowlisted host:port → response streamed back
          → fallback (connector without a stream channel): TunnelHub.dispatch long-poll, ≤ 10 MiB
          (upstream cookies kept host-only: Domain= stripped, dnb_* names refused)
```

**Streaming data path.**
- **No size limit.** Bodies stream in both directions with backpressure. Uploads are capped by `DNB_MAX_UPLOAD_MB` (default 1024).
- **Signed bodies.** Request bodies up to 1 MiB are buffered so the identity signature covers their SHA-256. Larger ones stream through and are signed as `UNSIGNED-PAYLOAD` (as in AWS SigV4).
- **End-to-end TLS for `https` apps.** TLS runs from the broker to the app and is verified against the broker's trust store, so the connector only ever relays ciphertext.
- **Flow control v2.** Each stream has its own 512 KiB window: the receiver acknowledges with `{t:'ack', sid, n}` as its consumer takes data. A slow app or a slow browser stalls only its own stream, never the connector's shared channel, and per-stream memory is bounded.
- **Backward compatible.** The window is negotiated (`win` on `open`/`opened`); older connectors keep channel-level backpressure, and connectors without a stream channel use the long-poll path.
- **Measured.** See `docs/perf/baseline.md`.
**Origin isolation.** Apps never run on the console origin. The console's session and CSRF cookies are host-only on the console host, so a malicious or compromised upstream app cannot read them or make credentialed console API calls. `/a/<alias>/…` on the console only redirects to a portal launch. Aliases are globally unique because they are hostnames.

Upstream apps can trust the identity headers (`X-DNB-Header-Version: 2`) by verifying, with the per-app signing secret (rotatable in the console):

```
X-DNB-Signature = "v2=" + hex(HMAC_SHA256(secret, join("\n", [X-DNB-Timestamp, X-DNB-User-Id, X-DNB-User-Email,
                     X-DNB-Group-Ids, X-DNB-Groups, X-DNB-Auth-Strength, X-DNB-Access, X-DNB-Session, METHOD, raw-path-and-query,
                     X-DNB-Content-SHA256, X-DNB-Principal-Type, X-DNB-Agent-Id])))   # agent id is empty for people
```

`X-DNB-Groups` and `X-DNB-User-Name` are comma-separated **percent-encoded** values (decode each item after splitting); authorize on `X-DNB-Group-Ids` where possible. Reject timestamps older than ~60 s, and check `X-DNB-Content-SHA256` against the body you received. The path is the raw, still percent-encoded request target the browser sent.

**Launch binding.** Opening an app is three hops: `<app>/__dnb/start?code=C1` (nonce cookie) → console `/api/portal/launch/confirm` (must be the same signed-in user) → `<app>/__dnb/finish?code=C2` (needs the nonce). A forwarded launch link therefore never signs anyone into someone else's session. On HTTPS, platform cookies use the `__Host-` prefix.

### 4.2b Access to native TCP apps (SSH, databases, Kubernetes)
```
Portal access request → decision → access session + single-use 5-min connect code
dnb connect <alias> --code … → POST /api/tunnel/exchange → tunnel credential (bound to the access session)
local TCP conn → WS /api/tunnel/connect → re-evaluate policy → StreamHub.open(group) → connector stream → TCP to app
                 (re-checked every DNB_REVERIFY_SECONDS; deny / session end / sign-out → connection closed + audited)
```
See [connector-model.md](connector-model.md#native-tcp-streams-ssh-databases-kubernetes-generic-tcp) for the frame protocol.

### 4.2c Multiple control-plane replicas
Connectors and users can land on different replicas:
- Each replica heartbeats into `replicas` (its `DNB_INTERNAL_URL`) and records attached connectors in `connector_presence`: the long-poll channel on every poll, the stream channel on attach and every 20 s.
- If a request needs a connector that isn't attached locally, the replica forwards it to the owning replica: web jobs via `POST /internal/v1/dispatch`, TCP streams via a WebSocket relay on `/internal/v1/stream`.
- Internal calls carry an HMAC over timestamp, method, path and body hash, with a key derived from `DNB_ENCRYPTION_KEY` and a 60 s window. They act only on the receiver's local connectors, so forwarding cannot loop, and they are blocked at the ingress.
- Periodic jobs use leases: the audit anchor is a cluster-wide lease, and each SIEM destination and each alert channel has a per-claim delivery lease, so nothing runs twice.
- Connector health, sessions and policy state already live in Postgres.

### 4.3 Connector lifecycle
Enrollment token (1 h, limited to N registrations for N replicas, stored hashed) → `POST /connector/v1/register` → connector secret (stored hashed server-side, 0600 on disk) → heartbeat every 10 s, which returns the app allowlist → long-poll `GET /connector/v1/poll` → `POST /connector/v1/respond/:jobId`. Missing heartbeats for 45 s → `offline` + `connector.heartbeat_failed` audit event → apps in that group return `CONNECTOR_UNAVAILABLE` with a clear message.

### 4.4 Device trust
Devices register from the portal (or the device agent) and receive a bearer credential, kept in an HttpOnly cookie for the browser and returned once for agents. Facts include OS, version, disk encryption, EDR and firewall. Outside demo mode, security facts are accepted **only from the device agent** (bearer token): browser registration starts with no attested controls. Posture is also **re-evaluated at decision time** against the current profile and clock, so a device that stops checking in, or a tightened profile, takes effect immediately.

**Device certificates.** Each tenant has a platform device CA (ECDSA P-256, key encrypted at rest). The agent generates its own key and sends a PKCS#10 CSR to `POST /api/device-agent/certificate`. The CSR signature is verified, and a 30-day clientAuth certificate is issued with `CN=<deviceId>` and SAN `urn:dnb:device:<deviceId>`; its SHA-256 fingerprint is pinned on the device. With `DNB_CLIENT_CERT_HEADER` set, mTLS terminates at the ingress and agent check-ins must present that exact certificate. A device with a certificate can no longer use its bearer token alone. The posture option "Require a device certificate" makes this cryptographic identity mandatory; revocation clears the pin.

**MDM / EDR signals.** `POST /hooks/v1/signals/<integrationId>` accepts HMAC-signed events with a 5-minute replay window:
- `device.compliance` from an MDM is the authoritative *managed* attestation and adds an `mdm_compliant` posture check
- `edr.status` and `edr.alert` from an EDR set the EDR fact or raise risk signals

Devices are matched by ID, serial number, or hostname plus user. The posture engine (`evaluatePosture`) produces `healthy | warning | blocked | unknown` with per-check remediation. Every evaluation is stored in `device_posture_checks`, and status changes are audited. **Managed** status is an MDM/admin attestation: users cannot self-assert it outside demo mode.

## 5. Data model

Migrations live in `apps/api/src/db/migrations`, are plain SQL and are applied in order at startup, each in its own transaction. All tenant-owned tables carry `tenant_id`, and every API query is tenant-scoped through the authenticated session's tenant. Tests verify cross-tenant isolation.

| Table | Notes |
|---|---|
| `tenants`, `organizations` | Tenant settings (guardrails, posture profile, sign-in) live in `tenants.settings` (JSONB). |
| `users`, `groups`, `group_memberships`, `roles`, `role_assignments` | Built-in roles: `super_admin`, `security_admin`, `app_owner`, `auditor`, `user`. Memberships record `source` (`local`/`idp`). |
| `identity_providers` | Client secrets are AES-256-GCM encrypted, write-only through the API. |
| `user_sessions` | SHA-256 of the opaque token, auth strength, idle + absolute expiry. |
| `devices`, `device_posture_checks` | Device and browser credentials stored hashed; fingerprint of the current (and, for a grace period, previous) device certificate. History is kept for 90 days. |
| `applications` | Type, internal host/port, alias, sensitivity, connector group, status, health, signing secret (encrypted). |
| `connector_groups`, `connectors` | Enrollment token hash + expiry; connector secret hash; heartbeat metrics. |
| `policies`, `policy_bindings` | Policy JSON (subjects, conditions, obligations) plus normalised target bindings for indexed lookup. Versioned, soft-deleted, with `status` for owner requests. |
| `access_sessions` | One per user × app launch; termination reason recorded. |
| `risk_signals` | Open signals feed the risk score: low 10, medium 25, high 50, critical 80, capped at 100. |
| `audit_events` | Append-only (trigger rejects UPDATE/DELETE/TRUNCATE), hash-chained per tenant. |
| `onboarding_steps` | Manual completion/skip; most steps are derived from real state. |

## 6. Policy model (summary)
See [policy-model.md](policy-model.md). Default deny, deny-overrides, guardrails merged into every allow policy (stricter wins), monitor mode for safe rollout, obligations (read-only, browser isolation), remediable outcomes (`REQUIRE_MFA`, `REQUIRE_STEP_UP`, `REQUIRE_MANAGED_DEVICE`).

## 7. Security architecture (summary)
See [threat-model.md](threat-model.md) for the full analysis. Highlights:
- Opaque, hashed session tokens; `HttpOnly; SameSite=Lax; Secure` (when HTTPS); idle (60 min) and absolute (12 h) expiry; rotation on privilege change.
- CSRF: double-submit cookie (`dnb_csrf` ↔ `X-CSRF-Token`) plus an Origin check on every cookie-authenticated mutation.
- Strict CSP, `frame-ancestors 'none'`, HSTS on HTTPS, `nosniff`, `no-referrer`.
- Rate limiting: global per IP (6000/min; offices share NAT addresses), per console session (1200/min) and per tenant, cluster-wide. Sign-in: 300/min per IP across login, passkeys, discovery and code exchange; password attempts 10/min per (IP, account) plus lockout; discovery lookups that find no organization 30/min per IP. Connector registration 20/min.
- All SQL parameterised; LIKE wildcards escaped; zod validation on every body and query.
- SSRF guard on all admin-supplied outbound URLs: IPv4/IPv6 reserved ranges including mapped forms, with the check pinned into the socket's DNS lookup (anti-rebinding). The control plane never connects to internal app hosts; only connectors do, and only to allowlisted targets.
- Secrets: env/secret manager only, a 32-byte master key for at-rest encryption, startup refuses insecure production config, and log and audit redaction.

## 8. Scaling and production path

| Concern | Today | Production path |
|---|---|---|
| App isolation | Per-app origin `<alias>.<apps domain>` | Optional per-app TLS client certs to upstream |
| Control-plane replicas | ✅ N replicas: connector presence in Postgres, HMAC-authenticated replica-to-replica forwarding (`/internal/v1/dispatch`, `/internal/v1/stream`), job leases | The plain per-IP limit is still per replica (session, tenant, agent and sign-in budgets are cluster-wide) |
| Tunnel transport | ✅ Web and TCP traffic over one multiplexed connector WebSocket with per-stream flow control; web is streamed (no size cap); long-poll kept as a fallback | Regional data-plane brokers separate from the control plane; mTLS connector identity; HTTP/2 to upstreams; per-app upstream CA pinning |
| Non-web apps | ✅ `dnb connect` plus a multiplexed connector WebSocket stream, with continuous verification | Signed native `dnb` binaries; SSH certificate issuance |
| Device identity | ✅ Device CA with 30-day certificates, mTLS binding, signed MDM/EDR webhooks | Keys in the TPM / Secure Enclave; native vendor adapters |
| Browser isolation | Decision + obligation recorded and surfaced | Route through a remote browser isolation service. |
| Sessions | ✅ PostgreSQL with an in-process authorization cache, invalidated by `NOTIFY` | — |
| Tracing | W3C `traceparent` propagated and logged | OTel SDK preloaded via `--import` (see operations.md). |

## 9. Technology choices

| Choice | Why |
|---|---|
| TypeScript end to end | One language for the policy engine (shared by API and UI for live previews), API, connector and console. |
| Fastify | Mature, fast, first-class hooks for auth/CSRF/metrics, built-in pino JSON logging. |
| PostgreSQL (PGlite locally) | Boring, reliable, transactional audit chain. PGlite is real Postgres compiled to WASM, so `make dev` and tests need no external services while running the same SQL as production. |
| Embedded policy evaluator | Deterministic, explainable, about 0.1 ms. The policy JSON is OPA-portable (see policy-model.md §OPA). |
| zod | Single source for validation and the generated OpenAPI document. |
| React + Vite + Tailwind | Standard, accessible and fast to iterate. |

## Multi-tenancy

Used when one deployment serves several organizations (self-hosted groups of companies or business units, IT service providers, or later hosting by us).


- **Tenants** are provisioned by the platform operator: `/platform/v1/*`, bearer `DNB_PLATFORM_TOKEN`, not registered at all when unset. Each tenant gets:
  - a plan and quotas: `maxUsers`, `maxApps`, `maxConnectors`, `maxDevices`, and `requestsPerMinute`, a per-tenant token bucket against noisy neighbours;
  - verified email domains;
  - a one-time super-admin invitation.

  Suspension takes effect at once. Sessions are revoked and connector streams are cut. Every credential lookup (sessions, app and tunnel sessions, connectors, enrollment, device agents, SCIM, webhooks, IdPs, passkeys, invites) refuses suspended tenants. Operator actions appear in the tenant's own audit log as `platform operator`.
- **Sign-in routing.** In order:
  1. `/login?org=<slug>`;
  2. the most specific *verified* email domain (DNS TXT `_dnb-verify.<domain>`; a domain is verified by one tenant only);
  3. the only tenant in single-tenant deployments.

  Otherwise the user must name the organization, so membership in another tenant is never revealed.
- **Isolation enforced by PostgreSQL (row-level security).**
  - Every request runs in a scope held in AsyncLocalStorage (`db/scope.ts`). It starts in *system* mode, for cross-tenant token lookups only, and switches to *tenant* mode as soon as the request is authenticated: session routes, the app proxy, tunnels, connectors, device agents, SCIM and webhooks.
  - Each pooled connection carries `dnb.tenant_id` / `dnb.bypass`, applied only when they change, and runs as the non-superuser role `dnb_app`.
  - Every table with `tenant_id` (and `tenants` and `webauthn_challenges`) has a FORCEd policy. With no scope set, a query sees nothing (fail closed).
  - Deliberate cross-tenant checks (hostname and domain uniqueness) use `asSystem()`.
  - Proven by `tests/security/rls.test.ts`, which shows a deliberately vulnerable route cannot read or write another tenant, and by `tests/security/tenant-sweep.test.ts`, which attacks every parameterized route with another tenant's real ids.
  - The `dnb_app` role also cannot alter the schema or disable the audit trigger.

## Machine and AI-agent identity

Agents (AI agents and service accounts) are their own principal type, scoped to a tenant. They are never people: policies for people never match them, and agent policies never match people.

- **Credentials and tokens.** OAuth 2.0 at `/oauth2/token`, using client credentials with HTTP Basic or form auth. Delegation uses `delegation_id=…` or RFC 8693 token exchange, and `/oauth2/revoke` revokes tokens. Access tokens are opaque (`dnba_…`), short-lived (15 min by default), stored hashed and checked on every request, so revocation is immediate. At most two live client credentials per agent allow rotation without downtime.
- **Agent request paths** are canonicalized, and ambiguous paths (`..`, encoded separators, `//`) are refused before policy evaluation. Upstream connection pools are per principal, never shared between users or agents.
- **Using an app.** The agent calls `https://<alias>.<apps domain>/…` with `Proxy-Authorization: Bearer <token>`, which keeps the app's own `Authorization` header untouched; `Authorization: Bearer dnba_…` also works. TCP apps go through `wss://…/api/tunnel/connect?app=<alias>`.
  - Each request is evaluated on its own: HTTP method and raw path, source IP, time.
  - The app receives the usual signed identity headers plus `X-DNB-Principal-Type: agent`, `X-DNB-Agent-Id` and `X-DNB-Agent-Name`. For delegated calls the user's id, email and groups are included too. The v2 signature also binds the principal type and agent id.
- **Agent policies** (`subjects.agents` / `allAgents`):
  - targets and actions;
  - `apiRules` (methods + path prefixes), `sourceIpRanges` (CIDR), `timeWindow`, and `delegatedOnly`;
  - obligations `requestsPerMinute` and `logRequests` (all requests, or writes only).

  Critical apps are reachable by agents only through a policy that names the app explicitly. Deny wins.
- **Delegation.** A user signed in with MFA lets an agent act for them on chosen apps and actions until an expiry. Effective access is the agent's policy ∩ the delegation ∩ the user's own current entitlement. The user can only delegate apps they are entitled to, and unconditional deny policies still win. The delegation dies when the user revokes it, when it expires, or when the user is disabled.
- **Kill switches and safeguards:**
  - disable an agent (its tokens are revoked and live tunnels closed immediately);
  - revoke a credential or a delegation;
  - organization-wide kill switch (`POST /api/agents/kill-switch`);
  - automatic suspension after `DNB_AGENT_DENY_THRESHOLD` (default 20) behavioural denials in 5 minutes, with a high-severity `agent_anomaly` risk signal.

  Every agent request (or every write, per policy) is written to the hash-chained audit log, attributed to the agent and to the user it acted for.

## Key management (envelope encryption)

- **Hierarchy.** A key-encryption key (KEK) held by a provider wraps per-tenant data keys. Data keys are versioned and stored only in wrapped form (`data_keys`, row-level security). A separate system data key covers non-tenant secrets: the OIDC state cookie and the replica-to-replica HMAC key.
  - Providers: `local` (`DNB_ENCRYPTION_KEY`, plus `DNB_ENCRYPTION_KEYS_PREVIOUS` during rotation) and `vault-transit` (HashiCorp Vault: the KEK never leaves Vault).
  - AWS or GCP KMS plug in through the `KeyProvider` interface in `services/keys.ts`.
- **Ciphertext v2** is `v2.<dataKeyId>.<iv>.<tag>.<ct>` (AES-256-GCM). The authenticated data is `<dataKeyId>|<purpose>`, so a value can't be moved to another field. A value can only be opened in the tenant that owns its key. Legacy v1 values still decrypt and are upgraded automatically at start-up (`migrateLegacy`).
- **Encrypted fields:** MFA seeds, IdP client secrets, the device-CA private key, SIEM auth headers and signing secrets, the mail server password, Slack and Teams webhook URLs, integration webhook secrets, app signing secrets.
- **Caching.** Unwrapped data keys are cached for 10 minutes, so the KMS is off the hot path.
- **Operations** (`npm run keys -- status | migrate-legacy | rotate-kek | rotate-tenant <id>`, and the operator API `/platform/v1/keys…`):
  - KEK rotation re-wraps data keys only.
  - Tenant key rotation creates a new data key and re-encrypts that tenant's secrets. Tenant admins can do this themselves under Settings → Data encryption. The old key is *retired*, and a sweep (every 5 minutes, cluster lease) re-encrypts stragglers written by replicas that still cached it. A retired key is destroyed only once it is unreferenced and the 10-minute grace period has passed.
  - **Crypto-shredding** (`POST /platform/v1/tenants/:id/crypto-shred`, suspended tenants only, slug confirmation required) destroys every data key of a tenant: all its secrets become permanently unreadable.

## Device agent (`apps/agent`, `dnb-agent`)

- **Enrollment.** In the portal, My device → *Install the device agent* issues a one-time code: 10 minutes, hashed, single use, bound to the requesting user. `dnb-agent enroll --url … --code …` sends:
  - the facts it collected;
  - a PKCS#10 CSR for an ECDSA P-256 key **generated on the device**.

  It receives a device token and a device certificate. A browser is bound to the device only through a single-use **claim link** that the agent opens in the default browser of its own machine (`dnb-agent claim` issues a new one). The link carries its token in the URL fragment, works for the same user, once, within 30 minutes, and gives the browser its **own** credential (`browser_token_hash`), never the agent's token. The agent's state lives in a 0600 file.
- **Running.** `dnb-agent run` checks in every 5 minutes. It renews the certificate with a **new** key when a third of its lifetime remains, presents the certificate for mutual TLS against https control planes, and stops cleanly (reporting why) when its credential is revoked. "Managed" is never self-asserted: an admin or a signed MDM webhook attests it.
- **Collectors** (read-only, fail closed, with evidence):
  - Linux: dm-crypt/LUKS under `/` (follows LVM); ufw, firewalld, nftables or iptables; EDR process names; DMI serial.
  - macOS: FileVault, Application Firewall, `ps`, `ioreg`.
  - Windows: BitLocker, `netsh advfirewall`, `tasklist`, `Win32_BIOS`.
- **Service templates:** systemd (hardened unit), launchd, and a Windows install script (scheduled task running as SYSTEM) in `apps/agent/packaging`.

## Operating at scale

- **Housekeeping** (`services/jobs.ts`, hourly, one replica at a time) deletes posture history older than 90 days, agent tokens a week after they expire, and enrollment codes nobody used 30 days after they expire.
- **WebSocket keepalive.** Every connector channel, tunnel and replica relay is pinged every 20 s and dropped after three unanswered pings, so a connection that died silently (NAT timeout, laptop asleep) is noticed within about a minute.

- **Authorization cache** (`services/authCache.ts`).
  - **What is cached:** sessions, app sessions, user facts, policies, settings, risk scores, app lookups, connector health and policy decisions, for up to `DNB_AUTH_CACHE_SECONDS` (default 15; 0 disables).
  - **Invalidation:** triggers on security-relevant columns `NOTIFY dnb_invalidate <tenant>` (migration 015), and every replica `LISTEN`s and drops that tenant's entries at once. A listener gap clears everything. Heartbeats, last-seen and last-activity updates don't fire.
  - **Result:** revocation, role, posture and policy changes apply on the next request. Decisions are re-evaluated whenever the tenant's generation changes, so policy edits reach open sessions immediately rather than after 30 s.
- **Rate limits** (`services/rateLimit.ts`).
  - Per source IP: 6,000/min by default, because offices sit behind one NAT address.
  - Per console session: 1,200/min. Per app session: 6,000/min. Tenant plan budgets and per-agent budgets also apply.
  - Session, tenant and agent budgets are cluster-wide. Replicas count locally and flush deltas once a second with one batched upsert into `rate_counters` (fixed one-minute windows), so the cluster stays within a limit up to about one second of traffic.
- **Audit log** (migration 017). `audit_events` is range-partitioned by month (`dnb_audit_partition()` creates upcoming months: at start-up, every 6 h by a leased job, or via `npm run audit -- partitions`), with a default catch-all partition.
  - Each partition is append-only and under forced row-level security.
  - Verification streams in batches.
  - Retention (`npm run audit -- retain --months N --archive-dir D`, owner-only) does the following for each expired month:
    1. checks SIEM delivery;
    2. verifies the chain;
    3. archives the rows (gzip NDJSON, SHA-256);
    4. writes per-tenant checkpoints;
    5. drops the partition.

    The chain continues from the checkpoint, and `verify-archive` re-proves an archive later.
- **Disaster recovery.** `npm run dr-drill` backs up with `pg_dump`, restores into a fresh database and proves the platform works on it: row counts, audit chains, MFA sign-in, secret decryption, and that the backup without the KEK reveals nothing.

### Browser ↔ device proof (optional, needs ingress mTLS)

When the posture setting **Require browsers to present the device certificate** is on, app-domain requests must carry a client certificate that does both of the following:
- chains to the tenant's device CA;
- matches the device bound to the session.

The ingress requests it as optional mTLS and forwards it in `DNB_CLIENT_CERT_HEADER`.
- After a renewal the previous certificate stays valid for browsers for 7 days, so the browser's key store can catch up. Revocation clears both and ends the device's sessions.
- Refusals are audited (`access.browser_certificate_refused`).
- The setting can't be turned on unless the ingress header is configured.
