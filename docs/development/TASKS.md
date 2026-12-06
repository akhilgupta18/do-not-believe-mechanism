# Task tracker

Legend: ✅ done · 🟡 partial / stub (with production path) · ⬜ not started

## Milestone 1: Architecture and project foundation ✅
- ✅ Monorepo (npm workspaces): `apps/{api,web,connector}`, `packages/{policy,shared}`, `infra/`, `docs/`, `tests/`
- ✅ Architecture document, threat model, onboarding guide
- ✅ PostgreSQL schema + migration runner (PGlite for zero-dependency local dev and tests)
- ✅ API skeleton (Fastify), error envelope, request IDs, OpenAPI generation
- ✅ Seed / demo data; `make dev`; Docker Compose
- ✅ Docker images built, scanned and published by CI (`release.yml`); Docker also available on the build host since 2026-11-28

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
- ✅ Identity-aware reverse proxy on per-app origins, continuous re-verification, signed identity headers
- ✅ Access allowed/denied flows with plain-language reasons; audit for every decision
- ✅ Non-web protocols: real decision + session; native TCP through `dnb connect` (signed native binaries remain)
- 🟡 Browser isolation: decision/obligation only; RBI integration is roadmap

## Milestone 6: Device trust ✅
- ✅ Device registration (portal + device-agent bearer API), posture engine, history, status-change audit
- ✅ Admin MDM attestation (managed flag), recheck, revoke
- ✅ Policy integration and end-user remediation messages
- ✅ Device certificates from a per-tenant platform CA, mTLS-bound
- ✅ Connector client certificates (7 days, renewed with a new key) and secret rotation with a one-day grace period; mTLS-bound behind the ingress like device agents (2026-12-06)
- 🟡 Agent puts the device certificate into browser stores (Windows user store, macOS login keychain, Linux NSS for Chrome and Firefox), at enrollment and after each renewal. Linux tested; **Windows and macOS untested on real machines**; on Windows the SYSTEM service can't update a person's store after a renewal (needs a logon task). Known limitations: on Linux the old certificate is deleted before the new one is imported, so a failed import leaves that browser without one until the next attempt; the store commands run synchronously and can delay a check-in during a renewal (2026-12-06)
- 🟡 Hardware-backed device keys: `KeyStore` interface in the agent (file store only) and a [design](hardware-device-keys.md); TPM / Secure Enclave / CNG implementations need real hardware and signing certificates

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
- ✅ First release: `v0.1.0` (2026-12-03; `ghcr.io/akhilgupta18/dnb-api`, `dnb-connector` and `dnb-backup`: `0.1.0`, `0.1`, `latest`; amd64 + arm64). Earlier trial versions (0.1.0 to 0.1.3, and a 0.1.0 published earlier the same day) were deleted; nobody used them. Two attack drills preceded this release (threat model A82 to A95). The first trial versions had a critical fault: `.env.example` had comments after empty settings, which Docker Compose passes as the value, so the operator token could be read in the template. Found by following the installation guide; the template, the API, the backup service, a test and the diagnostics drill now prevent it.
- ⬜ Make the two GHCR packages public (package settings on GitHub), so users can pull without credentials

## Planned work (reviewed 2026-11-28)
Only work that strengthens the product for its users **and** can be built and demonstrated end to end on the infrastructure we have today: one Linux machine (2 CPUs, 15 GB) with Node, PGlite and an unpacked PostgreSQL, headless Chromium, Python and, since 2026-11-28, Docker (test servers and privileged containers); no vendor or cloud accounts, no macOS or Windows. Everything else, with what it needs, is in [future-work-and-dependencies.md §8](future-work-and-dependencies.md#8-planned-work-that-needs-more-infrastructure).

Deployment model: self-hosted by each customer first (decision 2026-11-27, see [future-work-and-dependencies.md §6](future-work-and-dependencies.md#6-hosting-stages)).

### First roadmap
In order: earlier items are prerequisites or the biggest risks.

**Phase 1: safe to run (before the first customer)**
1. ✅ **Built-in backups and restore**: scheduled, encrypted database backups to a local disk or S3-compatible storage, an alert when a backup fails, and a one-command restore tested in CI. *Demo:* the single-server stack backing up to MinIO; wipe the database, restore, sign in.
2. ✅ **Break-glass access and an outage plan**:
   - ✅ identity provider down: sealed emergency admin accounts that work without SSO, with a loud alert and an audit event on every use (Settings → Emergency access; docs/operations.md#break-glass-access);
   - ✅ EDR, MDM or identity provider down: per-app *emergency mode* for critical apps marked eligible in advance; device checks relax to a registered device and break-glass sessions may connect; audited, at most 4 hours, ends by itself (app page → Emergency mode; docs/operations.md#emergency-mode);
   - ✅ DNB down: an outage runbook (what is down in five minutes, what stops working when, recovery for API/proxy, database and a lost server, out-of-band access, high availability), `DNBApiDown`/`DNBDatabaseDown` alerts, and API replicas spread across nodes and zones (docs/operations.md#outage-runbook).

   *Demo:* `make demo-outage` (stop the demo identity provider, sign in with the break-glass account, see the alert, open a critical app).
3. ✅ **Email and notifications**:
   - ✅ email: each organization's own SMTP server (Settings → Email), a test email, invitations by email, "Invite again";
   - ✅ alerts to administrators: emergency access, locked accounts, connectors, backups, policy requests waiting for approval; they follow the audit log, so an outage delays them but loses none;
   - ✅ the same alerts in Slack and Teams (incoming webhooks).

   Not emailed on purpose: links to set up a first authenticator, which must prove more than access to the mailbox (threat model R16), and device enrollment commands, which a user creates on the device itself. Access requests come with item 9. Still to check once with real accounts: a mailbox, a Slack workspace, a Teams channel.

   *Demo:* `make demo-notifications`.
4. ✅ **Safe upgrades and diagnostics**:
   - ✅ a diagnostics bundle in one command (versions, settings without secrets, health, logs, migration state, named problems), also when the API does not start (`infra/single-server/diagnostics.sh`; docs/operations.md#diagnostics; `make diagnostics-drill`);
   - ✅ an upgrade check that warns about vulnerable, unsupported and outdated versions from a signed release file, imported by hand or fetched if the operator allows it (Settings → Version and updates; docs/operations.md#updates);
   - ✅ migrations kept compatible with the previous version: a check on every migration, and the previous release and the new code side by side on one database in CI.

   Still needed from you: the signing key as a GitHub secret before the next release, and public releases before customers can use the automatic check.

   *Demo:* `make upgrade-drill` and `make diagnostics-drill`.

**Phase 2: close the attacks small companies actually suffer**

5. ⬜ **Helpdesk identity checks, self-service recovery and "my laptop was stolen"**:
   - before any MFA or passkey reset, the helpdesk verifies the caller: approval on an already-enrolled device, a manager's confirmation, or a one-time code through a second channel; resets are audited and followed by a cooling-off period with restricted access (helpdesk social engineering started several recent large breaches, e.g. MGM Resorts, 2023);
   - users recover a lost passkey through a verified flow, and can report a device lost, which revokes its certificate and ends its sessions at once.
6. ⬜ **Deeper device posture and lightweight detections**: server-side rules for built-in protection (Microsoft Defender on and current, macOS XProtect/Gatekeeper/SIP, Linux security updates), patch level, screen lock, local admin accounts, required/forbidden software; report-only detections (known-bad file hashes, suspicious startup/persistence entries) → device unhealthy and a risk signal. Collectors for Linux here; macOS/Windows collectors are future work. Boundary: no kernel sensor, no blocking; DNB responds through access, not on the machine.
7. ⬜ **DPoP for agent tokens (RFC 9449)**: a stolen agent token is useless without the agent's private key (closes the token-theft part of threat model R12).
   - `/oauth2/token` binds the token to the key thumbprint in the agent's DPoP proof (`cnf.jkt`).
   - The app proxy verifies a fresh proof on every request: signature, `htm`/`htu` match, `iat` freshness, single-use `jti` (cluster-wide), `ath` = hash of the token; the proof is stripped before forwarding.
   - TCP tunnels: proof checked once when the WebSocket connects.
   - Per-agent "require DPoP" (on by default for new agents; bearer only during migration).

**Phase 3: reasons to choose DNB**

8. ⬜ **Security baseline and score**: ready-made policy packs ("Small company baseline", "Strict for finance apps") applied in one click; an organization security score with concrete next steps ("12 users have no passkey", "3 apps allow unmanaged devices", "backups are failing"); a scheduled report (device compliance, risky users, unused apps and access, agent activity).
9. ⬜ **Just-in-time access requests**: a user requests an app for a stated reason and duration ("4 h of prod DB, incident #123"); the app owner or a security admin approves in the console or from a notification; access expires automatically; everything is audited.
10. ⬜ **MCP gateway**: DNB in front of MCP (Model Context Protocol) servers: per-tool authorization with argument rules ("read-only SQL only", "only these repositories"), delegation limits, an audit record for every tool call, and the existing kill switch and auto-suspension. *Demo:* a local MCP server and an agent.

### Next
- ⬜ **Guest and partner access**: outsiders sign in with their own company's identity provider or a passkey; an internal sponsor vouches for them; access expires automatically; restricted mode by default; no device enrollment.
- ⬜ **Four-eyes approval for risky admin actions**: disabling guardrails, deleting policies, granting super admin, crypto-shredding need a second admin's approval.
- ⬜ **Access reviews**: periodic campaigns to managers or app owners ("does Bob still need GitLab?"); unconfirmed access is removed at the deadline; results exported as compliance evidence.
- ⬜ **No standing credentials**: short-lived database credentials injected by the connector (the user never learns the password), then SSH certificates valid for minutes. *Demo:* PostgreSQL and `sshd` test containers.
- ⬜ **Session recording**: with DNB injecting database logins or issuing SSH certificates, log database queries and record SSH sessions per user.
- ⬜ **Human approval for agent actions**: an agent acting for a user asks for a sensitive write; the user approves, and only then does the request continue.
- ⬜ **Behaviour baselines for AI agents**: learn each agent's normal apps, endpoints, request volume and hours; raise risk or suspend automatically on deviation (catches a hijacked or prompt-injected agent acting within its permissions).
- ⬜ **PKCE-style binding for `dnb connect` and device-enrollment codes**: the CLI or agent starts the flow with the hash of its own secret and redeems the code with the secret, so a leaked code is useless to anyone else.
- ⬜ **Sign-in anomaly detection**: impossible travel, new country, new device, unusual hours, mass downloads from one app → risk signals policies already react to (country from `DNB_GEO_HEADER`).
- ⬜ **Faster reaction to device changes**: event-driven agent check-ins on change (today every 5 minutes), so a finding cuts access in seconds.
- ⬜ **"Is it down, or am I blocked?" in the portal**: app health next to each app (up, unreachable, connector offline).
- ⬜ **Per-request access log for people**: who, app, method, path, status, bytes, duration and `x-dnb-request-id` for every proxied request (today: launch decisions and denials; agents are already per request); a separate high-volume stream next to the audit log, streamed to the SIEM, retention per organization.
- ⬜ **Read auditing for sensitive views**: user and device details, user lists, audit-log searches, access reviews; configurable per organization.
- ⬜ **Complete operator audit**: audit records for instance-wide key rotation, key status, CA bundle download, the key and audit CLIs and the key-destruction job; a deployment-level, hash-chained log for events with no organization (unknown-organization sign-ins, invalid connector/agent credentials, CSRF failures, rate-limited requests, operator API calls).

**Docker-based (added 2026-11-28)**
- ✅ **Run the real single-server stack end to end** (rehearsed by hand 2026-12-02 with Caddy, PostgreSQL, two connectors and a browser, local certificates, images built from the release tags): install 0.1.0, publish and open an app, upgrade to 0.1.1, back up and restore, roll back, undo the upgrade, fresh 0.1.1 install. Found and fixed: the rollback command, the key name `keygen` prints, an unrecorded first backup, the order of the first steps.
- ⬜ **Single-server rehearsal as a CI job**: the same steps on every release, with the published images.
- ⬜ **Helm chart on a real Kubernetes cluster**: kind or k3d in Docker, 2 API replicas, rolling upgrade, NetworkPolicy and PodDisruptionBudget checked; becomes a CI job.
- ⬜ **One-line installer for the single server**: checks prerequisites, generates secrets and `.env`, starts the stack, prints the first-admin link; tested on fresh Ubuntu and Debian containers.
- ⬜ **Offline installs**: image bundle and mirroring to a private registry, install verified with outbound networking cut off (for regulated and air-gapped customers).
- ⬜ **Browser-based SSH and database consoles**: clientless access for contractors and unmanaged devices (no `dnb connect`), using the short-lived credentials above; tested against `sshd` and PostgreSQL containers. RDP stays future work.
- ⬜ **Windows sign-in for intranet apps (Kerberos)**: the connector obtains tickets for the user (constrained delegation). *Demo:* a Samba Active Directory domain controller and a Kerberos-protected site in containers.
- ⬜ **Access for services without stored secrets (Kubernetes)**: workloads authenticate with their Kubernetes service-account tokens, a third identity type next to people and AI agents. *Demo:* the kind cluster; GitHub Actions OIDC in CI.
- ⬜ **AWS KMS key provider**: `KeyProvider` implementation tested against LocalStack (a final check on a real AWS account later).
- ⬜ **Database-level auditing**: verify and document pgaudit for direct DBA changes that bypass DNB, using a PostgreSQL image with the extension.
- ✅ Keycloak (a full OIDC/SAML identity provider) as a check in CI and as `make test-keycloak`. It found that the default `groups` scope made Google, Microsoft Entra ID and Keycloak refuse the sign-in; fixed.

### Outside the code (owner: you)
- Make the GHCR packages public; decide whether the repository (or at least `infra/` and `docs/`) becomes public, so outsiders can install.
- Book an external penetration test once phase 1 is done.
- Request vendor sandboxes (CrowdStrike, Intune) and apply for an Apple Developer ID and a Windows code-signing certificate (long lead times); they unlock items in future-work §8.
- Find two or three design-partner companies to install DNB and confirm or reorder this list.

## Backlog (prioritised)
1. ✅ Multiple control-plane replicas (Postgres presence + HMAC replica-to-replica forwarding + job leases; no Redis needed). Suite also runs on real PostgreSQL (`make test-pg`, CI job).
2. ✅ Per-app subdomains for proxied apps (threat model R3)
3. ✅ WebAuthn passkeys: passwordless phishing-resistant sign-in, real step-up, self-service on the portal Security page, admin revocation, clone detection
4. ✅ Native TCP tunnelling: multiplexed connector WebSocket stream, `dnb connect` client, continuous verification, demo TCP service (signed native binaries remain)
5. ✅ Device CA (CSR enrollment, 30-day mTLS-bound certificates, revocation, posture requirement) and signed MDM/EDR signal webhooks (compliance = authoritative *managed*; EDR alerts → risk). Remaining: hardware-backed agent keys and native vendor connectors (current integration is a signed webhook a relay can call).
6. ✅ SAML 2.0 sign-in: strict signed-assertion validation, single-use InResponseTo, metadata import, SP metadata, wizard, test login
7. ✅ SCIM 2.0 user/group provisioning (Okta and Entra ID payload shapes, per-tenant tokens, immediate deprovisioning)
8. ✅ CI pipeline (`.github/workflows/ci.yml`): type-check, all test suites, browser E2E, API-doc drift check, `npm audit` (high+), Trivy image scans, Helm render; Dependabot security updates (routine version bumps off; quarterly upgrade pass)
9. ✅ Audit streaming to SIEM destinations (JSON, NDJSON, Splunk HEC; signed, ordered, at-least-once, backoff) and hourly hash-chain anchors with external verification

> External dependencies and pre-customer gaps: see [future-work-and-dependencies.md](future-work-and-dependencies.md).
