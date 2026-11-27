# Task tracker

Legend: ✅ done · 🟡 partial / stub (with production path) · ⬜ not started

## Milestone 1: Architecture and project foundation ✅
- ✅ Monorepo (npm workspaces): `apps/{api,web,connector}`, `packages/{policy,shared}`, `infra/`, `docs/`, `tests/`
- ✅ Architecture document, threat model, onboarding guide
- ✅ PostgreSQL schema + migration runner (PGlite for zero-dependency local dev and tests)
- ✅ API skeleton (Fastify), error envelope, request IDs, OpenAPI generation
- ✅ Seed / demo data; `make dev`; Docker Compose
- 🟡 Docker Compose and images written but **not yet built** here (no Docker on the build host)

## Milestone 2: Core identity and admin console ✅
- ✅ Local IdP: scrypt passwords, TOTP MFA, lockout, invitations
- ✅ OIDC: code + PKCE, JWKS signature verification, claim and group mapping, JIT provisioning, admin-only test login
- ✅ SAML 2.0 sign-in (see backlog item 6)
- ✅ Users, groups, memberships, built-in roles (super_admin, security_admin, app_owner, auditor, user), RBAC on every route
- ✅ Hash-chained, append-only audit log with verify and NDJSON export
- ✅ Onboarding checklist, derived from real state
- ✅ Admin console layout, IdP wizard, onboarding UI (Frontend Agent)

## Milestone 3: Applications and connectors ✅
- ✅ Application catalog (web, ssh, tcp, database, kubernetes, generic) with sensitivity, owner, alias, health
- ✅ Connector groups, single-use enrollment tokens, registration, heartbeat, offline detection + audit
- ✅ Deploy instructions: Docker, Kubernetes YAML, Helm, local
- ✅ Connectivity test via connector TCP probe
- ✅ Connector agent: outbound-only, allowlist, 0600 credential, demo private apps
- ✅ App onboarding wizard UI, connector health UI

## Milestone 4: Policy engine ✅
- ✅ Policy model (RBAC + ABAC), guardrails, deny requirements, obligations, monitor mode
- ✅ Explanations (reasons, remediation, trace), templates, plain-English translator
- ✅ Simulation and dry-run impact analysis APIs
- ✅ Policy builder UI (simple, advanced, templates, simulate, impact)

## Milestone 5: Access broker MVP ✅
- ✅ Portal APIs: apps with live status, access request → session, sessions, termination
- ✅ Identity-aware reverse proxy `/a/<alias>/`, continuous re-verification, signed identity headers
- ✅ Access allowed/denied flows with plain-language reasons; audit for every decision
- 🟡 Non-web protocols: real decision + session; `dnb connect` TCP client is roadmap
- 🟡 Browser isolation: decision/obligation only; RBI integration is roadmap

## Milestone 6: Device trust ✅
- ✅ Device registration (portal + device-agent bearer API), posture engine, history, status-change audit
- ✅ Admin MDM attestation (managed flag), recheck, revoke
- ✅ Policy integration and end-user remediation messages
- ✅ Device certificates from a per-tenant platform CA, mTLS-bound

## Milestone 7: Observability and enterprise readiness ✅
- ✅ Prometheus metrics, liveness/readiness, structured JSON logs with redaction, W3C trace context
- ✅ Alert rules, dashboard guide, runbooks, backup/restore, hardening checklist
- ✅ Kubernetes manifests (restricted PSS, NetworkPolicy, PDB) and Helm charts (platform + connector)
- 🟡 Terraform: placeholder with module plan

## Milestone 8: Polish and QA ✅ (remaining UI gaps below)
- ✅ Unit (policy, RBAC), API, integration (real connector over HTTP), security regression suites
- ✅ Web UI tests (Testing Library) for onboarding, wizard, portal denial, policy builder, API client
- ✅ Demo walkthrough
- ✅ Browser end-to-end tests (Playwright, headless Chromium) against the full stack: `make e2e`. Chromium's libraries are unpacked into `~/.local/pwlibs` by `scripts/setup-e2e.sh`, with no root needed.
- ✅ UI: edit an app's configuration (address, alias, sensitivity, connector group, owner), edit an IdP's configuration (connection changes require a new test login), rename users
- ✅ `make dev` stops every service on Ctrl-C (`scripts/dev.mjs` supervisor)

## Review 5 (2026-11-26): full-codebase review ✅
- ✅ Partial PATCH no longer resets defaulted fields (app sensitivity/environment/description/icon, SIEM format, group description)
- ✅ SAML responses bound to the starting browser (login CSRF); invitation tokens in the URL fragment; `/metrics` refuses proxied requests without a token
- ✅ Office-friendly sign-in limits (per IP 300/min, per (IP, account) 10/min, discovery misses 30/min); login page reports unloadable sign-in options
- ✅ Migrations and bootstrap serialized across replicas; Helm/k8s without snippet annotations; docker compose connector works; no public source maps
- ✅ Complete (streamed) audit export; connectivity test right after app creation; settings re-check only on posture changes (background); bounded impact analysis; batched entitlement review; narrower cache invalidation (migration 023)
- ✅ Console: pointer cursor under Tailwind v4, Users paging with filter-aware totals, de-duplicated denial reasons
- ✅ Low-severity follow-ups: `WEB_ORIGIN` production default; numeric env validation; connector exits on revocation; plain `node` shebangs; audit-sink lease renewal and forward-only cursor; per-tenant anchor heads; capped sink lag; onboarding EXISTS; `/internal/` rate-limit exemption only for signed pod-to-pod calls; atomic invite acceptance; `swk` = MFA; Vault KEK errors; rename duplicate checks; no credential hashes in device detail; atomic device enrollment; transactional demo seed; late stream "opened" closed; relay leak; cached tunnel re-checks tolerant of DB blips; cluster-wide agent kill; one device lookup per portal load; robust Location rewriting; explained upstream TLS failures; clearing a minimum OS version; no stale data across pages or on poll errors; MFA re-verification returns to the app
- ✅ Audit group commit: concurrent events of one tenant are written in one transaction under one per-tenant lock (the hash chain stays linear; events inside a caller's transaction stay atomic with it)

## Distribution (2026-11-26) ✅
- ✅ Installation guide (`docs/install.md`): single server and Kubernetes, from DNS to the first user opening an app, troubleshooting, release procedure
- ✅ Release workflow (`.github/workflows/release.yml`): on `vX.Y.Z`, tests, Trivy scan, multi-arch images with provenance and SBOM pushed to GHCR; charts default to their appVersion's image
- ✅ Single-server production stack (`infra/single-server`: Caddy on-demand TLS approved by `/tls/ask`, PostgreSQL with a least-privilege app role, read-only API container) and Docker connector stack (`infra/connector-docker`); both validated in CI (`docker compose config`, `caddy validate`)
- ✅ First release `v0.1.0` published (2026-11-26): `ghcr.io/akhilgupta18/dnb-api` and `dnb-connector` (`0.1.0`, `0.1`, `latest`; amd64 + arm64)
- ⬜ Make the two GHCR packages public (package settings on GitHub), so users can pull without credentials

## First roadmap (proposed 2026-11-27)
Ten items picked from the planned sections below, for the first self-hosted customers. Criteria: what a small or mid-size company needs to run DNB safely, what sets DNB apart, and what can be built and fully tested on one machine. Order matters: earlier items are prerequisites or the biggest risks.

**Phase 1: safe to run (before the first customer)**
1. ⬜ **Built-in backups and restore**: a self-hosted access product must survive a lost server.
2. ⬜ **Break-glass access and an outage plan**: DNB guards every app, so it must not lock the company out when the identity provider or DNB is down.
3. ⬜ **Email and notifications** (SMTP, Slack/Teams webhooks): prerequisite for alerts, break-glass warnings, access requests and helpdesk checks.
4. ⬜ **Self-hosted support kit**: release notes, security advisories with a supported-versions policy, and the diagnostics bundle.

**Phase 2: close the attacks small companies actually suffer**
5. ⬜ **Helpdesk identity checks, self-service recovery and "my laptop was stolen"**.
6. ⬜ **Built-in protection checks and deeper posture** (endpoint step 1): Defender/XProtect on and current, patch level, screen lock, local admins.
7. ⬜ **DPoP for agent tokens**: a stolen agent token becomes useless.

**Phase 3: reasons to choose DNB**
8. ⬜ **Security baseline and score**: one-click policy packs and concrete next steps for companies without a security team.
9. ⬜ **Just-in-time access requests**: time-boxed, approved, automatically expiring access.
10. ⬜ **MCP gateway**: per-tool authorization and audit for AI agents, where DNB can lead.

**Next in line**: no standing credentials and session recording, device trust for SaaS apps, the CrowdStrike Falcon adapter (needs a vendor sandbox), the per-request access log, guest and partner access.

**In parallel, outside the code** (owner: you):
- Make the GHCR packages public; decide whether the repository (or at least `infra/` and `docs/`) becomes public, so outsiders can install.
- Book an external penetration test once phase 1 is done.
- Request vendor sandboxes (CrowdStrike, Intune) and apply for Apple Developer ID and a Windows code-signing certificate, which have long lead times.
- Find two or three design-partner companies to install DNB and confirm or reorder this list.

## Token and code protection (planned 2026-11-27)
- ⬜ **DPoP for agent tokens (RFC 9449)**: sender-constrained tokens, so a stolen agent token is useless without the agent's private key (closes the token-theft part of threat model R12).
  - `/oauth2/token` binds the issued token to the key thumbprint in the agent's DPoP proof (`cnf.jkt`).
  - The app proxy verifies a fresh proof on every request: signature, `htm`/`htu` match the request, `iat` freshness, single-use `jti` (cluster-wide), `ath` = hash of the token. The proof is stripped before forwarding to the app.
  - TCP tunnels: proof checked once when the WebSocket connects.
  - Per-agent setting to require DPoP (on by default for new agents; bearer only during migration).
- ⬜ **mTLS-bound agent tokens (RFC 8705)** as an option, for agents that can present a client certificate end to end.
- ⬜ **PKCE-style binding for `dnb connect` and device-enrollment codes**: the CLI or agent starts the flow with the hash of its own secret (verifier) and redeems the code with the verifier, so a code leaked through terminal history, a screen share or chat can't be redeemed by anyone else. Keep today's 5/10-minute expiry and single use.
- ⬜ **Device Bound Session Credentials (DBSC)** for browser sessions, as browser support matures: binds console and app sessions to a device key without requiring ingress mTLS (today: *Require browsers to present the device certificate*).
- Note: PKCE (S256) is already used for OIDC sign-in to identity providers. It protects authorization codes, not issued tokens, so it is not a token-protection mechanism for agents (client credentials have no authorization code).

## Endpoint posture and hygiene (planned 2026-11-27)
Direction: two sources of evidence, one decision. Build the light DNB layer and the EDR adapters side by side; both feed the same device health and risk score, and the same policies decide access. Respond through access (unhealthy device → sessions ended, apps refused), never on the machine.

| | Customers with an EDR (Falcon, Defender, SentinelOne) | Customers without one (most small companies) |
|---|---|---|
| Protects the laptop | Their EDR | The OS's built-in protection, which DNB requires to be on |
| DNB adds | Adapter: EDR alert → access cut within seconds | Light layer: posture and hygiene findings → access cut |
| DNB does not | Replace or duplicate the EDR | Block malware or stop ransomware |

Boundary (do not cross): no kernel sensor, no execution blocking, no "own Falcon". DNB judges devices and controls access; it does not fight malware on them.

Order:
1. ⬜ **Built-in protection checks**: Microsoft Defender (real-time protection on, signatures fresh), macOS XProtect/Gatekeeper/SIP, Linux unattended security updates.
   ⬜ **Deeper posture**: OS and browser patch level against known-vulnerability feeds, screen lock, local admin accounts, required/forbidden software.
   Buildable and testable here; the foundation the other items plug into.
2. ⬜ **EDR/MDM adapters**: CrowdStrike Falcon first, then Microsoft Defender for Endpoint, SentinelOne, Intune and Jamf. Vendor verdicts and alerts → device posture and risk within seconds. Written against the vendors' published APIs; needs vendor sandbox tenants before it can be trusted.
3. ⬜ **Lightweight detections (report only)**: known-bad file hashes, suspicious startup/persistence entries, risky configuration changes → device unhealthy + risk signal.
   ⬜ **Faster reaction**: event-driven agent check-ins on change (today: every 5 minutes), so a finding cuts access in seconds.
   ⬜ **osquery integration** (optional): reuse customers' osquery checks as posture inputs.

Prerequisite for real rollout: signed native agent builds (see future-work-and-dependencies.md). Positioning until then: access control and device trust for small companies, used together with their OS's built-in protection and tested offline backups, not a complete security stack.

## Deployment model (decision 2026-11-27)
Self-hosted first; hosting-ready; run it ourselves only when we have the people for it. The code supports all stages already (multi-tenancy, operator API); what changes between them is who operates it. Details: [future-work-and-dependencies.md §6](future-work-and-dependencies.md#6-hosting-stages).

1. **Now: self-hosted.** Each customer runs DNB in their own cloud account or data center (single server or Kubernetes, see install.md). App traffic stays in their network; no 24/7 operations, SOC 2 or global points of presence needed on our side.
2. **Kept ready:** multi-tenancy and the operator API stay (also useful self-hosted: subsidiaries, business units, IT service providers).
3. **On demand: managed dedicated instances.** For customers who can't run servers: a separate single-customer install operated by us, in our cloud or in the customer's cloud account. Same software and install as self-hosted.
4. **Later: shared multi-tenant SaaS**, only with an operations team, SOC 2 Type II, regional brokers (DNB is in the data path: hosting carries all customer app traffic) and enough demand.

What a self-hosted product needs:
- ⬜ **Offline / disconnected installs**: documented image mirroring to a private registry, no runtime calls to the internet (already true for the API), offline install bundle.
- ⬜ **Diagnostics bundle**: one command that collects versions, configuration (secrets redacted), health, recent logs and migration state for a support ticket.
- ⬜ **Release notes and security advisories**: changelog per release, a security-advisory channel (GitHub Security Advisories), a supported-versions and upgrade policy.
- ⬜ **Upgrade check**: the console tells admins when they run an outdated or vulnerable version (opt-in, works offline by importing a release manifest).
- ⬜ **License keys** (only if licensed per user/organization): signed, offline-verifiable license files; no phone-home required.

## New features (planned 2026-11-27)
⭐ = recommended first. All are buildable and testable on one machine unless noted.

**Temporary and approved access**
- ⬜ ⭐ **Just-in-time access requests**: a user requests an app they aren't entitled to, for a stated reason and duration ("4 h of prod DB, incident #123"). The app owner or a security admin approves in the console (or Slack/Teams once notifications exist). Access expires automatically and everything is audited. Complements today's policy requests by app owners.
- ⬜ **Four-eyes approval for risky admin actions**: disabling guardrails, deleting policies, granting super admin, crypto-shredding etc. need a second admin's approval before they take effect.
- ⬜ **Access reviews**: periodic campaigns ("does Bob still need GitLab?") sent to managers or app owners; access not confirmed by the deadline is removed automatically; results exported as compliance evidence (SOC 2 / ISO). Builds on the existing "who has access" view.

**Privileged access (SSH, databases, Kubernetes)**
- ⬜ ⭐ **No standing credentials**: DNB issues short-lived credentials at connect time, so people never hold SSH keys or database passwords: an SSH certificate authority (minutes-long certificates), database credentials injected by the connector, per-session Kubernetes tokens.
- ⬜ **Session recording**: with DNB issuing SSH credentials or injecting database logins, record SSH sessions and log database queries per user, for privileged-access audits (today these connections are relayed end-to-end encrypted, so DNB can't see inside).
- ⬜ **Browser-based SSH, RDP and database consoles**: clientless access for contractors and unmanaged devices (no `dnb connect`). Adds **RDP** as an application type (not supported today).

**AI agents**
- ⬜ ⭐ **MCP gateway**: DNB in front of MCP (Model Context Protocol) servers. Per-tool authorization with argument rules ("read-only SQL only", "only these repositories"), delegation limits, an audit record for every tool call, and the existing kill switch and auto-suspension.
- ⬜ **Human approval for agent actions**: an agent acting for a user asks for a sensitive write; the user gets a prompt to approve, and the request continues only once they do. Extends delegations.

**Threat detection native to DNB**
- ⬜ **Sign-in anomaly detection**: impossible travel, sign-ins from a new country or a new device, unusual hours, mass downloads from one app → risk signals that policies already react to. Country detection needs an IP-to-location database.
- ⬜ **Data-loss controls in the proxy**: per-app limits on downloads by file type or size; watermarking, no copy/paste and no printing in restricted (isolated) mode.

**Operating DNB**
- ⬜ **Configuration as code**: a Terraform provider for DNB resources, plus a "policies in git" workflow with dry-run and impact checks in CI before changes go live.
- ⬜ **Self-service privacy tools**: per-tenant retention settings in the UI, a complete data export, and a "delete this organization" flow (crypto-shredding already exists).

**Larger, later**
- ⬜ **Network mode for legacy apps**: policy-governed WireGuard-style access to a network segment for apps that need more than one host and port (file shares, legacy desktop software). Large, and it pulls toward being a VPN: only if customers need it.

## End-to-end audit trail (planned 2026-11-27)
Today every security-relevant action is in the tamper-evident audit log (sign-ins, access decisions, sessions, TCP tunnels, every agent request, admin changes with before/after, devices, operator actions on a tenant, exports and integrity checks). Gaps to close so every action is traceable:
- ⬜ **Per-request access log for people**: who, app, method, path, status, bytes, duration and `x-dnb-request-id` for every proxied request (today: launch decisions and denials only; agents are already per request). A separate high-volume stream next to the audit log, streamed to the SIEM, with retention set per organization.
- ⬜ **Read auditing for sensitive views**: user and device details, user lists, audit-log searches, access reviews ("who viewed what"). Configurable per organization so it doesn't flood the log.
- ⬜ **Audit records for every operator and maintenance action**: instance-wide key rotation, key status, device-CA bundle download, the key and audit CLIs, the background key-destruction job (today: service logs only).
- ⬜ **Deployment-level audit log** for events with no organization: sign-ins for unknown organizations, invalid connector/agent credentials, CSRF failures, rate-limited requests, every operator API call. Hash-chained like the tenant logs and streamable to a SIEM.
- ⬜ **Database-level auditing (docs)**: recommend and document pgaudit on the customer's PostgreSQL, so direct changes by a DBA that bypass DNB are recorded (the audit table itself is already append-only, chained and anchored).
- Session recording for SSH and databases: see *No standing credentials* / *Session recording* under New features.

## More features (planned 2026-11-27, round 2)
⭐ = recommended first.

**Keeping a self-hosted install alive**
- ⬜ ⭐ **Built-in backups and restore**: scheduled, encrypted database backups to the customer's storage (S3-compatible, Azure Blob or local disk), an alert when a backup fails, and a one-command restore tested in CI. The single-server stack has no backup service today.
- ⬜ ⭐ **Break-glass access and an outage plan**:
  - Identity provider down: sealed emergency admin accounts that work without SSO, with a loud alert (and an audit event) on every use.
  - DNB down: a documented recovery runbook, and an optional per-app *emergency mode* an admin enables in advance for critical apps (fully audited, expires automatically).
- ⬜ **Upgrades without downtime**: rolling upgrades on Kubernetes, a short predictable restart on the single server, and migrations compatible with the previous version, so old and new run side by side and an upgrade can be rolled back.

**Who gets access**
- ⬜ ⭐ **Guest and partner access**: contractors, auditors and partner companies sign in with their own company's identity provider or a passkey; an internal sponsor vouches for them; access expires automatically; restricted mode by default; no device enrollment required. Today every user must exist in the customer's own identity provider.
- ⬜ **Automatic access from HR attributes**: rules such as "department = Finance gets the finance apps" (birthright access), updated automatically when someone changes team. When someone leaves, their sessions end the moment the identity provider disables them, not at the next check. Builds on SCIM.

**Apps that are hard to put behind DNB**
- ⬜ **Windows sign-in for intranet apps (Kerberos)**: the connector obtains Kerberos tickets on the user's behalf (constrained delegation), so internal sites that expect the Windows login work through DNB unchanged.
- ⬜ **Sign-in for legacy apps with their own login form**: DNB fills in the login from a stored credential; the user never sees the password. Pairs with *No standing credentials*.
- ⬜ **Finding internal apps**: connectors list the services reachable in their network (opt-in, rate-limited) and suggest them as apps, so onboarding becomes "confirm these" instead of "list every app".

**Working with the rest of the security stack**
- ⬜ **Shared Signals (CAEP / RISC)**: receive standard security signals ("session revoked", "account compromised") from Okta, Entra, Google and others, so an identity-provider alert cuts access at once; send DNB's own signals to them. The standards-based counterpart of the EDR adapters.
- ⬜ **Identity-header verification libraries**: small libraries for Node, Python, Go, Java and .NET (today: one example verifier), so internal apps can confirm a request came through DNB, with the same request-signature checks.

**Visibility and procurement**
- ⬜ **Security reports**: a dashboard plus scheduled PDF/CSV reports: device compliance across the fleet, risky users, unused apps and unused access (input for access reviews), agent activity.
- ⬜ **Translations and accessibility**: translated console and portal; an accessibility statement against WCAG 2.2. Often required in European and public-sector procurement.

**Later**
- ⬜ **Quantum-safe encryption**: hybrid post-quantum key exchange for TLS and connector tunnels once the runtime and browsers support it by default. Track now, build later.

## More features (planned 2026-11-27, round 3)
⭐ = recommended first.

**Gaps attackers actually use**
- ⬜ ⭐ **Helpdesk identity checks**: a helpdesk screen that verifies a caller before any MFA or passkey reset (approval on an already-enrolled device, a manager's confirmation, or a one-time code via a second channel). Resets are fully audited and followed by a cooling-off period with restricted access. Helpdesk social engineering started several recent large breaches (e.g. MGM Resorts, 2023).
- ⬜ **Self-service account recovery and "my laptop was stolen"**: users recover a lost passkey through a verified flow instead of calling an admin, and can report a device lost, which immediately revokes its certificate and ends its sessions.

**Reaching beyond private apps**
- ⬜ ⭐ **Device trust for SaaS apps** (Salesforce, Slack, Microsoft 365): DNB sits between the customer's identity provider and their SaaS apps (SAML/OIDC), so the same device and risk policies apply to SaaS sign-ins. One policy for every app, internal or SaaS.
- ⬜ **Access for scripts and pipelines without stored secrets**: CI jobs, scheduled tasks and Kubernetes services authenticate with the identity their platform already issues (GitHub Actions/GitLab OIDC tokens, Kubernetes service accounts, cloud workload identities). A third identity type next to people and AI agents; no long-lived API keys.
- ⬜ **Browser-only device checks for unmanaged devices**: a small browser extension reporting basic facts (OS and browser version, screen lock, known device) where the agent can't be installed (contractors, personal laptops). Weaker than the agent; pairs with guest access.

**Making it easy for small companies**
- ⬜ ⭐ **Security baseline and score**: ready-made policy packs ("Small company baseline", "Strict for finance apps") applied in one click, and an organization security score with concrete next steps ("12 users have no passkey", "3 apps allow unmanaged devices", "backups are failing").
- ⬜ **Easier installs**: VM images in the AWS, Azure and Google Cloud marketplaces, a one-line installer for the single server, the Helm chart listed on Artifact Hub.
- ⬜ **"Is it down, or am I blocked?" in the portal**: app health next to each app (up, unreachable, connector offline), so outages aren't reported as access problems.

**AI agents and compliance**
- ⬜ **Behaviour baselines for AI agents**: learn each agent's normal pattern (apps, endpoints, request volume, hours) and raise risk or suspend it automatically when it deviates. Catches a hijacked or prompt-injected agent acting within its permissions.
- ⬜ **Legal hold for audit data**: freeze an organization's or a user's audit records so retention and crypto-shredding can't delete them during an investigation or lawsuit.

## Backlog (prioritised)
1. ✅ Multiple control-plane replicas (Postgres presence + HMAC replica-to-replica forwarding + job leases; no Redis needed). Suite also runs on real PostgreSQL (`make test-pg`, CI job).
2. Per-app subdomains for proxied apps (threat model R3)
3. ✅ WebAuthn passkeys: passwordless phishing-resistant sign-in, real step-up, self-service on the portal Security page, admin revocation, clone detection
4. ✅ Native TCP tunnelling: multiplexed connector WebSocket stream, `dnb connect` client, continuous verification, demo TCP service (signed native binaries remain)
5. ✅ Device CA (CSR enrollment, 30-day mTLS-bound certificates, revocation, posture requirement) and signed MDM/EDR signal webhooks (compliance = authoritative *managed*; EDR alerts → risk). Remaining: hardware-backed agent keys and native vendor connectors (current integration is a signed webhook a relay can call).
6. ✅ SAML 2.0 sign-in: strict signed-assertion validation, single-use InResponseTo, metadata import, SP metadata, wizard, test login
7. ✅ SCIM 2.0 user/group provisioning (Okta and Entra ID payload shapes, per-tenant tokens, immediate deprovisioning)
8. ✅ CI pipeline (`.github/workflows/ci.yml`): type-check, all test suites, browser E2E, API-doc drift check, `npm audit` (high+), Trivy image scans, Helm render; Dependabot for npm, Actions and base images
9. ✅ Audit streaming to SIEM destinations (JSON, NDJSON, Splunk HEC; signed, ordered, at-least-once, backoff) and hourly hash-chain anchors with external verification

> External dependencies and pre-customer gaps: see [future-work-and-dependencies.md](future-work-and-dependencies.md).
