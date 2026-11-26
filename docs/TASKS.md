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
