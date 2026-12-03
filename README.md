# Do Not Believe Access Platform

Identity-aware access to **private applications**, never networks. Each request is checked against who the user is, the device they're on, and the context of the request. Decisions are explained in plain language and every action is written to a tamper-evident audit log. Private apps are reached through **outbound-only connectors**, so they need no inbound firewall holes.

```
Browser ──▶ Control plane (policy decision + broker + console) ◀── outbound HTTPS ── Connector ──▶ private apps
```

## Quick start (local demo)

Requires **Node.js ≥ 22.18** (images and CI use Node 26). Nothing else: the API embeds PostgreSQL (PGlite) when `DATABASE_URL` is unset.

```bash
make dev          # installs deps, starts API + console + connector simulator, seeds demo data
```

| What | URL |
|---|---|
| Admin console | http://localhost:5173/admin |
| User portal | http://localhost:5173/portal |
| Sign-in | http://localhost:5173/login |
| API docs (Swagger UI) / OpenAPI | http://localhost:8080/api/docs · http://localhost:8080/api/openapi.json |
| Health / readiness / metrics | http://localhost:8080/healthz · /readyz · /metrics |
| Published apps | `http://<alias>.apps.localhost:8080`, e.g. wiki, gitlab, grafana, payroll. Each app has its own origin; open them from the portal. |
| Connector simulator | runs in the `make dev` terminal; demo private apps on 127.0.0.1:9101–9104, reachable **only** through the connector |

### Demo accounts (local demo only)
Password for all: `demo-only-Passw0rd!`. MFA codes come from the **"Fetch demo code"** button on the sign-in page, which only exists in demo mode.

| User | Role / groups | Shows |
|---|---|---|
| `admin@demo.dnb.local` | Super admin | Full console |
| `alice@demo.dnb.local` | Engineering, healthy managed Mac | Allowed into GitLab / Grafana |
| `bob@demo.dnb.local` | Finance, **no MFA**, laptop with disk encryption **off** | Clear denial + remediation for Payroll |
| `carol@demo.dnb.local` | Application owner (Wiki, GitLab, Grafana, …) | Owner workflows, policy requests |
| `dave@demo.dnb.local` | Auditor | Read-only console |
| `erin@demo.dnb.local` | Contractor, unmanaged personal laptop | Browser-isolated wiki access; denied elsewhere |

Follow the 10-minute tour in **[docs/demo-walkthrough.md](docs/demo-walkthrough.md)**.

Other entry points: `docker compose up` (real Postgres; see [deployment](docs/deployment.md)) and `make reset` (wipe local data).

## Commands
```bash
make test     # policy engine, RBAC, API, integration (real connector), security regressions, web UI
make e2e      # browser end-to-end tests (headless Chromium against the full stack)
make lint     # type-check everything + production web build
make upgrade-drill        # the previous release and this code on one database: upgrade without failed requests, then back
make diagnostics-drill    # the support bundle of a healthy and a broken installation
make demo-outage          # single sign-on goes down: emergency account, alert, emergency mode
make demo-notifications   # email, Slack and Teams alerts with local stand-ins (Docker)
make help     # all targets
```

## What's inside

| Capability | Highlights |
|---|---|
| **Policy engine** | RBAC + ABAC (identity, groups, roles, device posture and ownership, location, time, auth strength, risk, session age, connector health, action). Default deny, deny-overrides, sensitivity **guardrails**, monitor mode, read-only/isolation obligations, explanations with remediation, templates, a plain-English translator, simulation and dry-run impact analysis. |
| **Identity** | Local IdP (scrypt, TOTP MFA, **passkeys/WebAuthn**, lockout, invites) and OIDC (PKCE, JWKS verification, claim + group mapping, JIT provisioning) with a guided setup wizard and test login. **SAML 2.0** sign-in, **SCIM 2.0 provisioning** (Okta and Entra ID). |
| **Device trust** | Registration, posture engine (managed, disk encryption, EDR, firewall, OS version, check-in freshness), history, remediation messages; **device certificates** from a per-tenant CA with mTLS binding; signed **MDM/EDR webhooks** (Intune, Jamf, CrowdStrike, Defender via relay). |
| **Apps & connectors** | 8-step app wizard, connector groups, short-lived enrollment tokens, copy-paste Docker/K8s/Helm commands, live health, connectivity tests, signed identity headers to upstream apps. |
| **Access broker** | Portal with live per-app status, identity-aware reverse proxy for web apps (each on its own origin), **native TCP tunnelling** for SSH, databases and Kubernetes via the `dnb connect` client, continuous re-verification, session management. |
| **Audit** | Every security-relevant event, append-only at the database level, SHA-256 hash chain with integrity verification, **signed real-time streaming to your SIEM** (Splunk HEC, NDJSON, JSON) and externally verifiable chain anchors. |
| **Email and alerts** | Invitations through each organization's own SMTP server; alerts by email, Slack and Teams about emergency access, locked accounts, connectors, backups and policy requests. Optional; alerts follow the audit log, so an outage delays them but loses none |
| **Operations** | Prometheus metrics + alert rules, JSON logs with redaction, request IDs, W3C trace context, Kubernetes manifests and Helm charts. |

## Install it for real
Step by step, from an empty server or cluster to users opening private apps: **[Installation guide](docs/install.md)**.
- **Single server** (Docker Compose, automatic HTTPS): `infra/single-server/`, about 20 minutes.
- **Kubernetes** (Helm, high availability): `infra/helm/`.

Images are published to `ghcr.io/akhilgupta18/dnb-api`, `dnb-connector` and `dnb-backup` (amd64 and arm64) for every release tag.

## Documentation
**[Installation guide](docs/install.md)** · **[Design document](docs/DESIGN.md)** · [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [Policy model](docs/policy-model.md) · [Connector model](docs/connector-model.md) · [Onboarding guide](docs/onboarding.md) · [Deployment](docs/deployment.md) · [Operations](docs/operations.md) · [API reference](docs/api.md) · [Developer guide](docs/developer-guide.md) · [Demo walkthrough](docs/demo-walkthrough.md) · [Task tracker](docs/TASKS.md)

## Status
Milestones 1–8 are implemented, including browser end-to-end tests. Remaining roadmap items, each with its production path, are listed in [TASKS.md](docs/TASKS.md):
- hardware-backed device keys
- native MDM/EDR vendor connectors (today: signed webhooks)
- a remote browser-isolation service
- signed native `dnb` binaries

## Security
Demo mode (seed data, demo MFA helper, simulated devices and security keys) is **refused in production**: the service will not start with `NODE_ENV=production` and demo mode enabled. Production requires `DNB_ENCRYPTION_KEY`, `DATABASE_URL` and an `https://` `PUBLIC_URL`. See the [hardening checklist](docs/operations.md#security-hardening-checklist-production).

## Device agent

`npm run agent -- facts` shows this machine's posture; see `apps/agent/packaging/README.md` to enroll and run it as a service.

## Future work

See [docs/future-work-and-dependencies.md](docs/future-work-and-dependencies.md) for external dependencies and what remains before an enterprise deployment.
