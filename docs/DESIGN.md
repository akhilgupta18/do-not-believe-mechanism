# Do Not Believe Access Platform — Design Document

| | |
|---|---|
| **Status** | Living document, describes the system as built (main branch, Nov 2026) |
| **Audience** | Engineers, security reviewers, solution architects, customer IT teams, operators |
| **Companion docs** | [architecture.md](architecture.md) (component detail) · [threat-model.md](threat-model.md) (A1–A75, R1–R16) · [policy-model.md](policy-model.md) · [connector-model.md](connector-model.md) · [deployment.md](deployment.md) · [operations.md](operations.md) · [api.md](api.md) · [future-work-and-dependencies.md](future-work-and-dependencies.md) |

**How to read this document.** Part I explains *what* the platform is and the concepts it is built on. Part II describes every feature and how it works. Part III covers security, data, scale and operations. Part IV contains step-by-step onboarding guides for every kind of user. Part V lists references, limitations and the roadmap. Each feature section ends with the configuration knobs and limits that apply to it.

---

## Contents

**Part I — Foundations**
1. [Executive summary](#1-executive-summary)
2. [Principles](#2-principles)
3. [Concepts and glossary](#3-concepts-and-glossary)
4. [Personas, roles and permissions](#4-personas-roles-and-permissions)
5. [System architecture](#5-system-architecture)

**Part II — Features**
6. [Identity and sign-in](#6-identity-and-sign-in)
7. [Devices and posture](#7-devices-and-posture)
8. [Applications and connectors](#8-applications-and-connectors)
9. [Policy engine](#9-policy-engine)
10. [Access flows](#10-access-flows)
11. [Data path](#11-data-path)
12. [AI agents and machine identity](#12-ai-agents-and-machine-identity)
13. [Multi-tenancy](#13-multi-tenancy)
14. [Audit, SIEM and risk](#14-audit-siem-and-risk)

**Part III — Security, data and operations**
15. [Security architecture](#15-security-architecture)
16. [Key management](#16-key-management)
17. [Data model](#17-data-model)
18. [Performance and scalability](#18-performance-and-scalability)
19. [Deployment and operations](#19-deployment-and-operations)

**Part IV — Onboarding guides**
20. [Platform operator: adding an organization](#20-platform-operator-adding-an-organization)
21. [Customer administrator: first-week setup](#21-customer-administrator-first-week-setup)
22. [Application owner](#22-application-owner)
23. [End user](#23-end-user)
24. [Security admin: onboarding AI agents](#24-security-admin-onboarding-ai-agents)
25. [Auditor](#25-auditor)

**Part V — Reference**
26. [API overview](#26-api-overview)
27. [Configuration reference](#27-configuration-reference)
28. [Error codes and user-facing messages](#28-error-codes-and-user-facing-messages)
29. [Testing and quality strategy](#29-testing-and-quality-strategy)
30. [Limitations, residual risks and roadmap](#30-limitations-residual-risks-and-roadmap)
31. [Appendices](#31-appendices)

---

# Part I — Foundations

## 1. Executive summary

The platform is a **Do Not Believe network access** service: it gives people, and AI agents, access to **individual private applications** (internal web apps, SSH hosts, databases, Kubernetes APIs) without putting them on a network. There is no VPN and no inbound firewall opening. Every request is:

1. **authenticated**: who is this? (password + MFA, passkeys, or enterprise SSO via OIDC / SAML; OAuth client credentials for agents);
2. **evaluated**: should this identity, on this device, from this place, with this risk, reach this app right now? (an explainable policy engine combining roles, groups and context);
3. **brokered**: the request travels through a **connector** that runs inside the private network and only makes *outbound* connections;
4. **verified continuously**: access is re-evaluated during the session, so revoking a user, a device or a policy takes effect on the next request;
5. **recorded**: in a tamper-evident, hash-chained audit log that can be streamed to a SIEM.

The platform is **self-hosted**: each customer runs it in their own cloud account or data center ([install.md](install.md)), so their app traffic and data stay in their network. One deployment can also serve **many organizations** (subsidiaries, business units, IT service providers, and later managed or shared hosting by us), isolated by PostgreSQL row-level security, each with its own data-encryption key. Hosting stages: [future-work-and-dependencies.md §6](future-work-and-dependencies.md#6-hosting-stages).

**What makes it different:**
- **Explainability**: every decision says *why* in plain language and *what to do next* ("Turn on FileVault, then re-check your device").
- **AI agents as first-class principals**: agents get their own identities, narrow per-API policies, user delegation bounded by the user's own access, kill switches and automatic suspension.
- **Defense in depth that is tested**: more than 70 documented attack scenarios with regression tests; several full security reviews; isolation proven by attacking every route with another tenant's real identifiers.

## 2. Principles

In priority order:

1. **Secure by default.** Default deny: nothing is reachable until an allow policy covers it. Strict defaults (MFA, managed devices for critical apps). Production refuses to start with insecure configuration.
2. **Least privilege everywhere.** Users get the `user` role only. Agents get nothing until a policy names them. Connectors serve only allowlisted `host:port` targets. The database role used by the application cannot alter the schema.
3. **Explain everything.** Decisions carry reasons and remediation. Admins see the full trace; end users never see policy internals.
4. **Continuous verification.** A decision is not a session-long promise. Changes (revocation, posture, policy, risk) apply on the next request.
5. **No inbound exposure.** Private networks only ever make outbound HTTPS connections to the control plane.
6. **Boring, observable technology.** TypeScript, PostgreSQL, standard protocols (OIDC, SAML, SCIM, OAuth 2.0, WebAuthn, mTLS), Prometheus metrics, structured logs.
7. **Simple to onboard.** Wizards with live validation, a checklist measured from real state, and copy-paste commands.

## 3. Concepts and glossary

| Term | Meaning |
|---|---|
| **Tenant / organization** | A customer. Every row of customer data carries a `tenant_id`; PostgreSQL row-level security enforces isolation. |
| **Platform operator** | Whoever runs the deployment: the customer's IT team (self-hosted) or us (managed or shared hosting). Provisions tenants, sets plans and quotas, suspends, rotates keys. Uses the operator API, never tenant data. |
| **User** | A person in a tenant. Signs in locally (password + MFA/passkey) or through the tenant's identity provider. |
| **Group** | A set of users (local, SCIM-provisioned, or mapped from IdP groups). Policies are written against groups. |
| **Role** | Platform permission set: `super_admin`, `security_admin`, `app_owner`, `auditor`, `user` (§4). |
| **Identity provider (IdP)** | Okta, Microsoft Entra ID, Google Workspace, Ping, ADFS… connected via OIDC or SAML 2.0. |
| **SCIM** | Automatic user/group provisioning from the IdP (RFC 7644). |
| **Session (portal session)** | A signed-in browser session to the console/portal. 12 h absolute, 60 min idle. |
| **Auth strength** | `password` < `mfa` < `phishing_resistant` (passkeys / security keys). |
| **Device** | A computer registered to a user, with posture facts reported by the device agent or MDM. |
| **Posture** | The device's security state: `healthy`, `warning`, `blocked`, `unknown`, derived from checks (§7). |
| **Device agent (`dnb-agent`)** | Program on the device that reports posture and holds the device certificate. |
| **Device certificate** | X.509 certificate issued by the tenant's device CA to a key generated on the device. Proves device identity (agent check-ins, and browsers via mTLS). |
| **Application (app)** | A private resource: `web`, `ssh`, `database`, `kubernetes`, `tcp`, `generic`. |
| **Alias / app origin** | Each web app is served at its own origin `https://<alias>.<apps domain>`, isolated from the console and from other apps. |
| **Sensitivity** | `low`, `medium`, `high`, `critical`. Drives mandatory **guardrails**. |
| **Connector** | Outbound-only agent in the private network that relays traffic to allowlisted apps. |
| **Connector group** | Interchangeable connectors for one network location; apps are assigned to groups. |
| **Policy** | Rule that allows or denies subjects access to targets under conditions, with obligations (§9). |
| **Decision** | Result of a policy evaluation: an outcome (ALLOW, DENY, REQUIRE_MFA…), a reason code, plain-language reasons, remediation, obligations and an admin-only trace. |
| **Access session** | Created when a user is allowed into an app; carries the app-origin cookie or the TCP tunnel credential; re-verified continuously (TCP tunnels through the trigger-invalidated cache; a tunnel tolerates 2 failed re-checks during a database blip and fails closed on the 3rd). |
| **Launch** | The three-hop flow that turns a portal decision into an app-origin session bound to the requesting user and browser. |
| **Identity headers** | Signed `X-DNB-*` headers the broker adds so apps know who is calling (v2 signature). |
| **Agent (AI agent / service account)** | Non-human principal with OAuth client credentials (§12). Not to be confused with the device agent. |
| **Delegation** | A user's grant that lets an agent act on their behalf for specific apps and actions until an expiry. |
| **Kill switch** | Instant suspension of one agent or all agents of a tenant. |
| **Risk signal** | An open indicator (failed logins, EDR alert, agent anomaly, manual) that raises a user's risk score. |
| **Audit event** | Immutable, hash-chained record of who did what, when, from where, and why it was allowed or denied. |
| **Anchor** | Periodic snapshot of the audit chain head, streamed off-box to prove later that history was not rewritten. |
| **KEK / data key** | Key-encryption key (held by a KMS provider) and per-tenant data-encryption keys (wrapped by the KEK). |
| **Crypto-shredding** | Destroying a tenant's data keys so all its secrets become permanently unreadable. |

## 4. Personas, roles and permissions

### 4.1 Personas

| Persona | Goals | Main surfaces |
|---|---|---|
| **End user** (employee, contractor) | Open the apps I need, quickly, from my laptop; understand why something is blocked | Portal: My apps, My device, Security, AI agents; `dnb connect` for TCP apps |
| **Application owner** | Publish my app, decide who uses it, keep it healthy | Admin: Applications (owned only), policy requests, audit of my apps |
| **Security admin** | Define access policy, manage users, devices, agents, respond to incidents | Admin console (everything except super-admin powers) |
| **Super admin** | Own the tenant: settings, identity providers, encryption, domains, everything | Admin console (all) |
| **Auditor** | Read-only oversight: decisions, audit log, configuration | Admin console (read-only) |
| **Platform operator** | Run the deployment: install and upgrade, provision tenants, quotas, suspension, keys, retention, DR | Operator API, CLIs, infrastructure |
| **AI agent / service** | Call specific internal APIs, possibly on behalf of a user | OAuth token endpoint, app origins, TCP tunnels |

### 4.2 Roles and permissions

Every user has `user`. Other roles are granted explicitly; only super admins can grant or remove `super_admin`, and super admins can't be disabled, deleted or signed out by anyone but another super admin (nor touched by SCIM).

| Permission | super_admin | security_admin | app_owner | auditor | user |
|---|:-:|:-:|:-:|:-:|:-:|
| `users:read` / `users:write` | ✓/✓ | ✓/✓ | ✓/— | ✓/— | — |
| `groups:read` / `groups:write` | ✓/✓ | ✓/✓ | ✓/— | ✓/— | — |
| `devices:read` / `devices:write` | ✓/✓ | ✓/✓ | — | ✓/— | — |
| `apps:read` / `apps:write` | ✓/✓ | ✓/✓ | ✓/owned only | ✓/— | — |
| `connectors:read` / `connectors:write` | ✓/✓ | ✓/✓ | ✓/— | ✓/— | — |
| `policies:read` / `policies:write` | ✓/✓ | ✓/✓ | ✓/request only | ✓/— | — |
| `sessions:read` / `sessions:write` | ✓/✓ | ✓/✓ | — | ✓/— | — |
| `audit:read` | ✓ | ✓ | owned apps only | ✓ | — |
| `risk:read` / `risk:write` | ✓/✓ | ✓/✓ | — | ✓/— | — |
| Reset a user's authenticator app / issue an MFA setup link (`users:write`, never for yourself) | ✓ | ✓ (not super admins) | — | — | — |
| `idp:read` / `idp:write` | ✓/✓ | ✓/✓ | — | ✓/— | — |
| `agents:read` / `agents:write` | ✓/✓ | ✓/✓ | — | ✓/— | — |
| `settings:read` / `settings:write` | ✓/✓ | ✓/— | — | ✓/— | — |
| `portal:use` | ✓ | ✓ | ✓ | ✓ | ✓ |

`settings:write` (tenant settings, domains, encryption rotation, disabling password sign-in) is super-admin only.

## 5. System architecture

### 5.1 Context

```
                         ┌──────────────────────── Control plane (N replicas) ────────────────────────┐
 Browser ── HTTPS ──────▶│  Console + portal API      Policy engine (PDP)       Audit log (hash chain)  │
   │  (console origin)   │  Identity (local, OIDC,    Access broker (PEP)       SIEM streaming, anchors │
   │                     │   SAML, SCIM, passkeys)    App proxy per origin      Jobs (leased)           │
   └─ HTTPS ─────────────│  Operator API              Agent OAuth server        Auth cache + NOTIFY     │
     (<alias>.<apps>)    │                            Stream hub / tunnel hub   Rate limiter (shared)   │
 dnb client ── WSS ──────▶│                                  ▲                                          │
 AI agent ── HTTPS ─────▶│                                  │                   PostgreSQL (RLS)        │
 Device agent ─ HTTPS ──▶│                                  │                   KEK provider (env/Vault)│
 MDM / EDR ─ webhooks ──▶└──────────────────────────────────┼──────────────────────────────────────────┘
                                                            │ outbound only: HTTPS + one WebSocket
                                       ┌────────────────────┴───────────────────┐
                                       │ Customer network: connectors (2+/site) │──▶ wiki:443  gitlab:443
                                       │  allowlist = assigned apps' host:port  │──▶ db:5432   k8s:6443
                                       └────────────────────────────────────────┘
```

### 5.2 Components

| Component | Code | Responsibility |
|---|---|---|
| Control plane | `apps/api` (Fastify, TypeScript) | All APIs, sign-in, policy decisions, app proxy, tunnels, operator API, jobs |
| Policy engine | `packages/policy` | Pure evaluator for people (`evaluate`) and agents (`evaluateAgent`), posture evaluation, natural-language policy translator, CIDR and path canonicalization |
| Shared model | `packages/shared` | Types, roles → permissions, error codes |
| Web console | `apps/web` (React, Vite, Tailwind) | Admin console, app-owner views, end-user portal |
| Connector | `apps/connector` | Outbound agent in customer networks |
| TCP client | `apps/cli` (`dnb`) | Local listener for SSH/DB/K8s apps |
| Device agent | `apps/agent` (`dnb-agent`) | Posture collection, certificate enrollment/renewal, browser claim links |
| Infrastructure | `infra/helm`, `docker-compose.yml` | Helm charts for platform and connector, Prometheus rules |
| Tools | `tools/loadtest`, `tools/dr` | Load tests, disaster-recovery drill |

### 5.3 Trust boundaries

1. **Internet ↔ control plane** (TLS at the ingress; everything authenticated; per-IP, per-session, per-tenant budgets).
2. **Console origin ↔ app origins** (separate origins and `__Host-` cookies: an app cannot read or ride console credentials).
3. **Control plane ↔ customer network** (connectors initiate outbound; they enforce their own allowlist and refuse cloud-metadata addresses).
4. **Tenant ↔ tenant** (application checks *and* PostgreSQL row-level security; per-tenant data keys).
5. **Application ↔ database** (non-superuser role `dnb_app`: no schema changes, audit is append-only).
6. **Replica ↔ replica** (HMAC-authenticated internal calls; refused by the API when relayed by the ingress).
7. **Platform ↔ KEK** (master key outside the database: environment or Vault Transit).

### 5.4 Technology choices

TypeScript end to end; Node.js (≥ 22.18; images use 26); Fastify 5; PostgreSQL 16+ (PGlite for development/tests); zod schemas (also generate OpenAPI); React 19; `@simplewebauthn`; `@node-saml/node-saml`; `@peculiar/x509`; `ws`; Prometheus client; Playwright and Vitest for tests. No ORMs: SQL is parameterized and reviewed.

---

# Part II — Features

## 6. Identity and sign-in

### 6.1 Sign-in routing (which organization?)

In multi-tenant deployments the login page must know the organization before showing sign-in options:

1. **Organization link**: `https://access.example.com/login?org=acme`.
2. **Verified email domain**: a user types `alice@eu.acme.com`; the most specific *verified* domain (`eu.acme.com`, then `acme.com`) routes to the tenant.
3. **Single-tenant deployments**: the only tenant.
4. Otherwise the page asks for the **organization**. It never reveals which organizations an unclaimed email belongs to. Lookups that find no organization are rate-limited (30/min per IP, anti-enumeration); lookups that resolve an organization share the office-sized per-IP budget (300/min), because a whole office signs in through one NAT address.

Domains are verified by a DNS TXT record (`_dnb-verify.<domain>` = `dnb-domain-verification=<token>`) or by the operator; a domain can be verified by one tenant only, and unverified claims neither route nor block.

### 6.2 Local accounts

- **Invitation** (admin → one-time link, 7 days) → the user sets a password (≥ 12 characters, must not contain the email name). There are no default passwords anywhere.
- **Passwords**: scrypt (N = 2^15). Identical responses and timing for unknown users and wrong passwords.
- **Lockout**: 5 consecutive failures lock the account for 15 minutes and raise a `failed_logins` risk signal.
- **Authenticator app (TOTP) MFA**: users set it up themselves on **Security** (scan the QR code or type the key, then confirm with a code). **A password alone is never enough to enroll the *first* authenticator**, so someone who stole a password can't enroll their own phone. One of these is needed: the session created by accepting the invitation (30 minutes; new users land on Security with a welcome prompt), a **one-time setup link** issued by another administrator (*Users → user → MFA setup link*; bound to that user, single use, 24 h, token in the URL fragment so it never reaches logs), or a recent MFA/passkey sign-in. The new secret is held encrypted and *pending* for 10 minutes and is discarded after 5 wrong codes. Replacing or removing it requires an MFA sign-in from the last 30 minutes. Any change signs the user out of their other sessions, and the setup session is *not* upgraded to MFA strength (the code counts from the next sign-in). SSO accounts are refused, since their IdP enforces MFA. Admins with `users:write` can **reset** it for a lost phone, which also signs the user out everywhere and returns a fresh setup link; only super admins can reset a super admin, and nobody can reset their own or issue their own link. When enrolled, sign-in creates an `mfa_pending` session (10 minutes) that accepts only the code. Codes are single-use (atomic claim of the time step). 5 wrong codes cancel the sign-in; 10 per account (across sign-ins) lock it for 15 minutes and raise a high-severity `mfa_bruteforce` signal. Successful MFA rotates the session token.
- **Passkeys (WebAuthn)**: discoverable credentials with user verification; sign in with no password (`phishing_resistant`), or use as step-up. Adding/removing a passkey requires an MFA-strength sign-in from the last 30 minutes. Cloned authenticators (non-increasing counter) are refused and raise a `passkey_clone` signal. Passkey sign-in honors lockouts and SSO-only tenants.
- **SSO-only tenants**: super admins can disable password sign-in once an IdP has passed a test login and at least one active super admin is linked to it. While it is off, the last provider, or the last one a super admin is linked to, can't be disabled or deleted (prevents locking everyone out).

### 6.3 Enterprise SSO

**OIDC** (Okta, Entra ID, Google, any OIDC): authorization code + PKCE (S256) + `state` + `nonce` in an encrypted 10-minute cookie. The `id_token` is verified against the IdP's JWKS (RS*/PS256/ES*; never `none`/HS*); `iss`, `aud`, `exp`, `nonce`, and `azp` for multi-audience tokens are checked. `amr` maps to auth strength. `email_verified` is trusted only when the `email` claim is the one mapped.

**SAML 2.0** (ADFS, Ping, OneLogin, Okta/Entra SAML): SP-initiated only. Signed assertions required; audience, issuer and time window checked; `InResponseTo` always required and consumed atomically (no unsolicited or replayed responses); assertion IDs remembered cluster-wide. Responses are **bound to the browser** that started the sign-in (a `__Host-dnb_saml` nonce cookie set at `/start`, SameSite=None so the IdP's cross-site POST carries it): a response posted by any other browser is refused (login CSRF). The admin wizard parses IdP metadata and shows the ACS URL and SP entity ID.

**Account linking** (shared by OIDC and SAML): the IdP identity (provider + subject/NameID) is authoritative. Email links an existing account only the first time and only when trusted (OIDC `email_verified`, an explicit per-IdP opt-in for SAML, or a user created by a SCIM token bound to *that* IdP). Administrator accounts are never auto-linked: they link themselves from Portal → Security (`POST /api/auth/sso-link`), which needs a recent MFA sign-in and then a sign-in at the provider with the same email address. Anyone else may do the same, for example when the IdP sends no `email_verified`. New users are created just in time with the `user` role; IdP group mappings sync on every sign-in. SSO failures reach the login page as fixed codes, never attacker-controlled text.

**Wizard flow**: choose provider → issuer/metadata (validated live; only public `https://` URLs) → client credentials (encrypted, never shown again) → claim mappings (`email`, `name`, `groups`, `amr`) → group mappings → **test login** (no session; shows the claims received) → enable.

### 6.4 SCIM provisioning

`/scim/v2` implements Users and Groups (RFC 7644) for Okta, Entra ID and others, with per-tenant bearer tokens (hashed, revocable, optionally bound to one IdP).
- Provisioned users get only the `user` role; SCIM can never create, modify or remove administrators.
- `active: false` disables the user and ends every portal, app and tunnel session immediately.
- SCIM memberships (`source = scim`) are never removed by SSO group sync (`source = idp`), and vice versa.
- Plan quotas (max users) apply.

### 6.5 Sessions

| Property | Value |
|---|---|
| Token | 256-bit opaque, stored as SHA-256 only |
| Cookie | `__Host-dnb_session` (HTTPS), HttpOnly, SameSite=Lax, host-only on the console origin |
| Lifetime | 12 h absolute (`SESSION_TTL_MINUTES`), 60 min idle (`SESSION_IDLE_MINUTES`) |
| CSRF | Double-submit token (`__Host-dnb_csrf` + `X-CSRF-Token`) plus an Origin allowlist on every cookie-authenticated mutation |
| Revocation | Logout, admin "sign out everywhere", user disabled/deleted, tenant suspended, SCIM deactivation: effective on the next request (cache invalidated by database triggers) |
| Per-session budget | 1,200 requests/min (`DNB_SESSION_RATE_PER_MINUTE`), cluster-wide |
| Sign-in budgets | Per source IP 300/min (an office shares one NAT address); password attempts 10/min per (IP, account); discovery lookups that find no organization 30/min per IP (anti-enumeration) |
| Invitation links | `/accept-invite#token=…`: the token is in the URL fragment, so it never reaches server or proxy logs |
| SAML browser binding | `/start` sets a `__Host-dnb_saml` nonce cookie (`dnb_saml` on plain-http localhost; SameSite=None, Secure, HttpOnly, 10 min); the ACS accepts a response only from the browser that holds it (login-CSRF defence, like the OIDC state cookie) |

## 7. Devices and posture

### 7.1 Device lifecycle

```
Portal: My device → "Install the device agent"
   → one-time enrollment code (10 min, single use, bound to the user)
dnb-agent enroll --url … --code …
   → collects facts, generates an ECDSA P-256 key ON THE DEVICE, sends facts + CSR
   ← device token + device certificate (30-day lifetime, from the tenant device CA) + claim link
   → opens the claim link in THIS machine's browser → that browser is bound to the device
dnb-agent run (service)
   → check-in every 5 min (facts → posture recomputed)
   → renews the certificate with a NEW key when a third of its lifetime remains
   → stops cleanly if the credential is revoked
```

- A user may register up to 10 devices; plan quotas (max devices) apply.
- "Managed" is **never self-asserted**: only an admin (device page → *Managed by IT*) or a signed MDM webhook can attest it.
- Admins can bind the device's **MDM serial** (from the MDM console) so MDM events match only that device. Serials reported by the device itself are never used for matching.
- **Browser binding**: the browser is linked to a device only through a single-use claim link that the agent opens on its own machine (same user, once, within 30 minutes; token in the URL fragment). `dnb-agent claim` issues a new link. The browser gets its own credential, never the agent's token.

### 7.2 Posture checks

| Check | Default | Severity | Source |
|---|---|---|---|
| `known_os` | always | blocking | agent |
| `managed` | required | blocking | admin attestation or MDM webhook |
| `disk_encryption` | required | blocking | agent (LUKS/FileVault/BitLocker) or MDM |
| `edr` | required | blocking | agent (EDR process running) or EDR webhook |
| `firewall` | off | advisory (warning) | agent |
| `os_version` | macOS ≥ 14.0, Windows ≥ 10.0.19045, iOS ≥ 17, Android ≥ 13 | blocking | agent |
| `mdm_compliant` | when MDM reports | blocking | MDM webhook |
| `device_certificate` | optional | blocking | valid certificate (presented over mTLS when configured) |
| `checkin_fresh` | ≤ 24 h | blocking | last check-in time |

Status: **healthy** (all pass), **warning** (only advisory failures), **blocked** (any blocking failure), **unknown** (no device). Each check carries a plain message and remediation ("Turn on FileVault in System Settings › Privacy & Security, then re-run the posture check."). The tenant edits the profile in Settings → Device posture; changing it re-evaluates every device in the background (access decisions already use the new profile immediately). An empty minimum OS version means no minimum.

### 7.3 Device agent collectors

Read-only, fail closed (unknown = false), with evidence returned on every check-in.

| Platform | Disk encryption | Firewall | EDR | Serial |
|---|---|---|---|---|
| Linux | root filesystem on dm-crypt/LUKS (follows LVM layers) | ufw, firewalld, nftables input policy drop, iptables INPUT filtering | known process names (CrowdStrike, Defender, SentinelOne, Cortex, Elastic, …; extensible via `DNB_AGENT_EDR_PROCESSES`) | DMI |
| macOS | `fdesetup status` (FileVault) | Application Firewall | `ps` | `ioreg` |
| Windows | BitLocker protection status of the system drive | `netsh advfirewall` (all profiles on) | `tasklist` | `Win32_BIOS` |

Service templates: hardened systemd unit, launchd plist, Windows install script (scheduled task running as SYSTEM) (`apps/agent/packaging`).

### 7.4 Device identity (certificates and mTLS)

- Each tenant has a **device CA** (ECDSA P-256, 10-year, private key envelope-encrypted). CSRs must prove possession; accepted keys are ECDSA P-256/384 or RSA ≥ 2048.
- **Agent mTLS**: with `DNB_CLIENT_CERT_HEADER` set (the ingress forwards the client certificate), a device that has a certificate must present it on every check-in; another device's valid certificate is rejected.
- **Browser mTLS** (posture setting *Require browsers to present the device certificate*): on app origins, the browser must present the certificate of the device bound to its session. A copied cookie or claim link on another machine is refused. After a renewal the previous certificate stays valid for browsers for 7 days. Revocation clears both and ends the device's sessions. The setting can't be enabled without ingress mTLS.
- **Revocation** (admin): certificate and agent token revoked together, the device's app sessions end; the device must re-enroll.

### 7.5 MDM and EDR signals

`POST /hooks/v1/signals/<integration id>` with `X-DNB-Timestamp` and `X-DNB-Signature: v1=HMAC-SHA256(secret, "<ts>.<raw body>")`. A 5-minute window applies, and each signature is accepted only once (a replay gets 409).

| Event | Effect |
|---|---|
| `device.compliance` `{device, managed?, compliant?, diskEncrypted?, osVersion?}` | Attests managed/compliant (overrides agent claims for these fields); posture recomputed |
| `edr.status` `{device, edrRunning}` | EDR running/not running |
| `edr.alert` `{device?/user?, severity, title, description?}` | Opens a risk signal on the user/device |
| `user.risk` `{user, severity, title}` | Opens a risk signal on the user |

`device` matches `{id}` (platform device id) or `{serialNumber}` (admin-bound MDM serial only). Vendors that cannot send this format need a small adapter (see [future-work-and-dependencies.md](future-work-and-dependencies.md)).

## 8. Applications and connectors

### 8.1 Application types

| Type | Access path | Typical use |
|---|---|---|
| `web` | Browser via the app's own origin `https://<alias>.<apps domain>` | Internal websites, dashboards, APIs (agents too) |
| `ssh` | `dnb connect` local port → SSH client | Bastions, servers |
| `database` | `dnb connect` → psql/mysql/etc. | Production databases |
| `kubernetes` | `dnb connect` → `kubectl --server https://127.0.0.1:<port>` | Cluster APIs |
| `tcp` / `generic` | `dnb connect` → any TCP client | Anything else |

Every app has an **owner**, a **sensitivity** (low/medium/high/critical), an **internal address** (host and port as seen from the connector), a **connector group**, an **alias** (globally unique hostname label), an environment, and a **signing secret** for identity headers (rotatable).

### 8.2 Application lifecycle

1. **Register** (wizard: type → internal address → owner → sensitivity → connector group → who gets access → test connectivity → review). Created as a **draft**.
2. **Test connectivity**: the connector performs a TCP connect to the internal address (rate-limited). A connector that doesn't know the app yet (created seconds ago) refreshes its allowlist first, so the test works immediately.
3. **Publish**: users can see and launch it, subject to policy.
4. **Edit**: owners may edit their apps. Once an app is published or approved, its address, connector group, type and sensitivity are security-admin-only (no retargeting an approved app to another system).
5. **Decommission**: all sessions end; the app disappears from portals.

Target safety: cloud metadata hostnames and link-local, reserved and multicast ranges are refused for everyone, and loopback targets are admin-only. The connector independently refuses link-local/metadata destinations, checking the address it actually dials.

### 8.3 Connectors

| Concept | Detail |
|---|---|
| Connector group | One network location (e.g. "HQ Datacenter", "AWS eu-west-1"); run ≥ 2 connectors per group for high availability |
| Enrollment token | 1 hour, limited to N registrations (one per replica), stored hashed |
| Credential | 256-bit secret per connector, stored hashed; on disk mode 0600; revocation is immediate and drops its live streams |
| Allowlist | Returned on every heartbeat (every 10 s): the exact `{appId, host, port, protocol}` set of its group. Anything else is refused. |
| Health | Offline after 45 s without a heartbeat → audited; apps report `CONNECTOR_UNAVAILABLE` |
| Channels | (a) **stream channel**: one persistent outbound WebSocket multiplexing all TCP and web streams; (b) **long-poll** request/response (fallback for older connectors) |
| Network needs | Outbound TCP 443 to the control plane; reachability to app host:port; DNS. **No inbound rules.** |

Deployment: Docker one-liner, Helm StatefulSet (credential on a small volume), or `npm run dev:connector` (with demo apps).

## 9. Policy engine

### 9.1 Policy anatomy (people)

```jsonc
{
  "name": "Engineering → source code", "effect": "allow", "mode": "enforce", "enabled": true, "priority": 100,
  "subjects": { "groups": ["grp_eng"], "users": [], "roles": [], "everyone": false },
  "targets":  { "applications": ["app_gitlab"], "sensitivities": [], "all": false },
  "actions":  ["connect", "read", "write"],
  "conditions": {
    "minAuthStrength": "mfa", "device": "healthy", "requireManagedDevice": true,
    "allowedCountries": ["DE","US"], "blockedCountries": ["KP"],
    "timeWindow": { "days": [1,2,3,4,5], "startHour": 8, "endHour": 18, "timezone": "Europe/Berlin" },
    "maxRiskScore": 60, "maxSessionAgeMinutes": 240, "allowUnmanagedViaIsolation": false
  },
  "obligations": { "readOnly": false, "browserIsolation": false }
}
```

### 9.2 Decision algorithm

1. **Pre-checks**: disabled user → `USER_DISABLED`; unpublished app → `APP_NOT_PUBLISHED`. Connector health is checked only after entitlement, so non-entitled users never learn whether an app is up.
2. **Guardrails**: allow policies are merged with the tenant's sensitivity guardrails, and the stricter value wins:

   | Sensitivity | Default guardrail |
   |---|---|
   | low | risk ≤ 90 |
   | medium | registered device, risk ≤ 80 |
   | high | MFA, healthy-or-warning device, risk ≤ 70 |
   | critical | phishing-resistant MFA, healthy **managed** device, risk ≤ 50 |

3. **Monitor mode** policies are evaluated and recorded but never change the outcome (`policy.monitor_mismatch` events show disagreements).
4. **Deny policies** are mandatory requirements: a matching deny blocks unless all its conditions pass; an unconditional deny always blocks. Deny overrides allow.
5. **Default deny**: no matching allow → `NOT_ENTITLED`.
6. **Allow**: any fully satisfied allow policy grants access; obligations decide the outcome (`BROWSER_ISOLATION` > `ALLOW_READ_ONLY` > `ALLOW`).
7. **Closest policy explanation**: otherwise the allow policy with the fewest failures is explained and mapped to the most helpful outcome (`REQUIRE_MFA`, `REQUIRE_STEP_UP`, `REQUIRE_MANAGED_DEVICE`, or `DENY` with the primary reason).

### 9.3 Outcomes

| Outcome | Meaning | Portal behavior |
|---|---|---|
| `ALLOW` | Full access | Launch |
| `ALLOW_READ_ONLY` | GET/HEAD only | Launch; writes refused (session kept) |
| `BROWSER_ISOLATION` | Unmanaged device on a low-risk app | Restricted mode: read-only, downloads blocked, no caching |
| `REQUIRE_MFA` / `REQUIRE_STEP_UP` | Stronger sign-in needed | "Verify with MFA" / "Use a passkey or security key" |
| `REQUIRE_MANAGED_DEVICE` | Use a managed device | Device guidance |
| `DENY` | Not allowed | Reasons + remediation |

### 9.4 Explanations

Every decision carries `reasons[]` (safe for end users), `remediation[]` (concrete steps), `trace[]` (per-policy subject, target and condition results; admins and auditors only, never returned by portal endpoints) and `durationMs`. The audit log stores the rendered explanation.

### 9.5 Authoring

- **Templates**: standard workforce, sensitive (managed + healthy), privileged/admin, contractor browser-only, read-only, geo-block.
- **Plain English** (deterministic grammar, not an LLM; refuses unknown names): *"Allow Engineering to access GitLab from managed healthy devices with MFA during business hours"*.
- **Simulate**: user × app × device × auth strength × country × risk, optionally with an unsaved draft.
- **Impact preview**: every user × app before and after, showing who gains or loses access; required before saving changes to enforce-mode policies.
- **Safe rollout**: save in monitor mode, watch mismatches, then enforce.
- **App-owner requests**: owners propose policies (status `requested`); security admins approve or reject.
- Policy changes apply to open app sessions on their next request (decision cache invalidated by database triggers).

### 9.6 Agent policies

Agent policies name agents (`subjects.agents` or `allAgents`) and may add `apiRules` (methods + path prefixes), `sourceIpRanges`, `timeWindow`, `delegatedOnly`, and obligations `requestsPerMinute` and `logRequests`. People and agents are never mixed in one policy. Details are in §12.

## 10. Access flows

### 10.1 Web app (people)

```
1. Portal → POST /api/portal/apps/:id/access
      decision (audited as access.allowed / access.denied / access.challenge)
      allowed → access session (60 min) + launch code C1 (60 s)
2. Browser → https://<alias>.<apps>/__dnb/start?code=C1      (app origin)
      sets a 2-minute nonce cookie, redirects to the console
3. Console → /api/portal/launch/confirm?code=C1             (must be the SAME signed-in user)
      issues C2 bound to the nonce, redirects back
4. Browser → https://<alias>.<apps>/__dnb/finish?code=C2     (needs the nonce cookie)
      sets the app-origin session cookie (__Host-dnb_app), redirects to the requested page
5. Every request on the app origin:
      app session → still-valid portal session → (browser certificate, if required)
      → continuous verification (decision reused ≤ 30 s per session and action, re-evaluated
        immediately after any user/device/policy/risk change) → signed identity headers → app
```

A forwarded launch link never logs anyone into someone else's session. If verification fails mid-session, the session ends and the user gets an HTML page that explains why. A write refused by a read-only grant does not end the session.

### 10.2 Native TCP (people)

```
Portal → access decision → connect code (5 min, single use) + exact command
dnb connect <alias> --code … [--local-port …] [--url …]
   → POST /api/tunnel/exchange → tunnel credential bound to the access session
   → listens on 127.0.0.1 only
each local connection → WSS /api/tunnel/connect → policy re-evaluated → connector stream → app
re-checked every 30 s; deny / session end / sign-out closes the connection (audited with bytes up/down)
```

### 10.3 Identity headers (what apps receive)

| Header | Value |
|---|---|
| `X-DNB-Principal-Type` | `user` or `agent` |
| `X-DNB-User-Id`, `X-DNB-User-Email` | The user (for agents: the delegating user, else empty). An address with non-ASCII characters is percent-encoded |
| `X-DNB-User-Name` | Percent-encoded display name |
| `X-DNB-Groups` / `X-DNB-Group-Ids` | Percent-encoded names / ids (authorize on ids) |
| `X-DNB-Agent-Id`, `X-DNB-Agent-Name` | For agent requests |
| `X-DNB-Auth-Strength` | `password`, `mfa`, `phishing_resistant`, or `agent` |
| `X-DNB-Access` | Decision outcome (e.g. `ALLOW_READ_ONLY`) |
| `X-DNB-Session`, `X-DNB-Request-Id`, `X-DNB-Timestamp` | Correlation and freshness |
| `X-DNB-Content-SHA256` | Body hash (bodies ≤ 1 MiB) or `UNSIGNED-PAYLOAD` |
| `X-DNB-Header-Version` | `2` |
| `X-DNB-Signature` | `v2=` + hex HMAC-SHA256(app secret, canonical string), see §31.1 |

Client-supplied `x-dnb-*` headers, platform cookies, `Authorization` (except for agents using `Proxy-Authorization`), `Forwarded` and `X-Forwarded-*` from the client are stripped.

### 10.4 Deny experience

Every refusal explains itself: *Why* (plain reasons) and *What you can do* (remediation), plus a request ID for support. Portal tiles show the status (available / action required / unavailable / denied) before launch.

## 11. Data path

### 11.1 Streaming HTTP

For web apps the broker speaks HTTP/1.1 to the app **itself** over a tunnel stream; the connector is only a TCP relay to the allowlisted `host:port`.

- **No size limit** on responses; uploads up to `DNB_MAX_UPLOAD_MB` (1 GiB default), streamed and never held in memory.
- **TLS end to end** for `https` apps (broker ↔ app, certificate verified); the connector relays ciphertext only.
- **Raw request target** forwarded and signed exactly as the browser sent it (no decoding of `%2F`, `%3F` or CR/LF).
- **Connection pools per principal**: never shared between users or agents, which protects apps that authenticate the connection (NTLM/Negotiate). Idle pools are evicted after 2 minutes.
- Upstream timeout: 120 s of silence → 504.
- Fallback: connectors without a stream channel use the long-poll path (bodies ≤ 10 MiB).

### 11.2 Stream channel and flow control

Frames on the connector WebSocket: `open` (with `win`) → `opened` (with `win`) / `error`; binary `[u32 stream id][bytes]`; `ack {n}`; `close`. **Flow control v2**: each stream has a 512 KiB window, and the receiver acknowledges as its consumer takes data. A slow app or browser stalls only its own stream, and memory per stream is bounded. The window is negotiated, so older connectors fall back to channel-level backpressure.

### 11.3 Multiple replicas

Replicas register in `replicas` and record which connectors are attached to them (`connector_presence`). Work for a connector attached elsewhere is forwarded: web jobs via `POST /internal/v1/dispatch`, streams via a WebSocket relay `/internal/v1/stream`. Both are HMAC-authenticated with a key derived from the system data key, with a 60 s window, and blocked at the ingress. Periodic jobs take cluster-wide leases.

## 12. AI agents and machine identity

### 12.1 Concepts

An **agent** is a non-human principal: an AI agent (assistant, copilot, autonomous workflow) or a service account. It belongs to one tenant, has an owner, and **gets nothing until a policy names it**. Policies for people never match agents, and vice versa.

### 12.2 Credentials and tokens

- **Client credentials**: `client_id` (`zag_…`) + secret (`zas_…`, shown once, stored hashed). At most two live credentials per agent, for zero-downtime rotation.
- **Token endpoint** `POST /oauth2/token` (RFC 6749 §4.4), client authentication via HTTP Basic or form fields:
  - `grant_type=client_credentials` → token on the agent's own authority;
  - `grant_type=client_credentials&delegation_id=…`, or RFC 8693 token exchange (`subject_token=<delegation id>`, `subject_token_type=urn:dnb:params:oauth:token-type:delegation`) → token **on behalf of** a user.
- **Access tokens** are opaque (`dnba_…`), short-lived (default 15 min, configurable 1 min – 24 h per agent), stored hashed, and **checked on every request**, so revocation is instant. `POST /oauth2/revoke` (RFC 7009).

### 12.3 Using apps

- Web/API apps: `https://<alias>.<apps domain>/…` with `Proxy-Authorization: Bearer <token>`. The app's own `Authorization` header passes through untouched, and our token is never forwarded. `Authorization: Bearer dnba_…` also works, but then the app receives no `Authorization`.
- TCP apps: `wss://<console>/api/tunnel/connect?app=<alias>` with the bearer token.
- Every request is evaluated individually (HTTP method, canonical path, source IP, time). Ambiguous paths (encoded separators, dot segments, `//`, backslashes) are refused with 400 before evaluation.
- Apps receive signed identity headers with `X-DNB-Principal-Type: agent` and the agent id and name, plus the delegating user's identity for delegated calls.

### 12.4 Agent policies

| Field | Meaning |
|---|---|
| `subjects.agents` / `allAgents` | Which agents |
| `targets`, `actions` | Which apps; `read` (GET/HEAD/OPTIONS) vs `write` (everything else, including WebDAV) vs `connect` (TCP) |
| `conditions.apiRules` | Allowed methods and path prefixes. Allow rules match case-sensitively; deny rules case-insensitively. API rules never authorize TCP tunnels. |
| `conditions.sourceIpRanges` | CIDR allowlist (IPv4/IPv6) |
| `conditions.timeWindow` | As for people |
| `conditions.delegatedOnly` | Only with a user's delegation |
| `obligations.readOnly` | Writes refused |
| `obligations.requestsPerMinute` | Per-agent budget (default 600/min when unset) |
| `obligations.logRequests` | `all` (default) or `writes` |

**Guardrail**: critical apps are reachable by agents only through a policy that names the app explicitly, never via "all apps" or "all critical apps".

### 12.5 Delegation ("act on behalf of")

A user (signed in with MFA or a passkey) delegates in the portal (**AI agents**): choose the agent, the apps, the actions (read, write, TCP connect) and an expiry (1 h – 30 days). Effective access is:

> **agent policy ∩ delegation (apps, actions, expiry) ∩ the user's own current entitlement**

A user cannot delegate apps they cannot use themselves; another agent cannot use the delegation; revoking it, its expiry, or disabling the user stops the agent on the next request.

### 12.6 Safeguards

| Safeguard | Effect |
|---|---|
| Disable agent | All tokens revoked, live tunnels closed, new tokens refused |
| Revoke credential | Its tokens die |
| Revoke delegation (user or admin) | Delegated tokens die |
| **Tenant kill switch** | Every agent token revoked, tunnels closed on every replica at once (`dnb_agent_kill` NOTIFY), no tokens issued until lifted |
| **Automatic suspension** | 20 behavioral denials in 5 minutes (e.g. a prompt-injected agent probing) → agent disabled, high-severity `agent_anomaly` risk signal, audited |
| Rate limits | Per agent (cluster-wide) and per tenant |
| Audit | Every request (or every write), attributed to the agent and the delegating user; query-string values never stored |

## 13. Multi-tenancy

### 13.1 Tenant lifecycle

| Stage | How |
|---|---|
| Create | Operator API: name, slug, first admin email, plan, quotas, domains → one-time super-admin invite (72 h) and sign-in link `/login?org=<slug>` |
| Operate | Tenant admins manage everything inside; operator sees counts only, never tenant data |
| Change plan | Quotas: `maxUsers`, `maxApps`, `maxConnectors`, `maxDevices`, `requestsPerMinute` |
| Recover access | Operator issues a new super-admin invite |
| Suspend | Immediate: sessions revoked, connector streams cut, every credential (sessions, app/tunnel sessions, connectors, enrollment, device agents, SCIM, webhooks, IdPs, passkeys, invites, agents) refused |
| Reactivate | Everything works again; credentials were not deleted |
| Offboard | Suspend → crypto-shred (destroys data keys, all secrets unreadable) → data retention per contract |

Every operator action appears in the tenant's own audit log as `platform operator`.

### 13.2 Isolation (defense in depth)

1. **Application layer**: every query filters by the caller's `tenant_id`.
2. **Database layer**: PostgreSQL **row-level security** on every table with `tenant_id`, FORCEd (applies to the table owner too), queries run as non-superuser role `dnb_app`. Each request runs in a *scope*: **system** mode only for cross-tenant token lookups (session token, connector secret, SCIM token, launch codes); **tenant** mode as soon as the request is authenticated. In tenant mode PostgreSQL returns and accepts only that tenant's rows; with no scope set, queries see nothing (fail closed). Deliberate global checks (hostname and domain uniqueness) use an explicit, reviewable escape hatch.
3. **Cryptography**: per-tenant data keys; a ciphertext opens only in its tenant.
4. **Proof**: a deliberately vulnerable test route cannot read or write another tenant's data; an automated sweep attacks **every parameterized route** (59+) with another tenant's real ids and checks that nothing leaks or changes.

### 13.3 Fair use

Per-tenant request budget (`requestsPerMinute`) counts console, app-proxy and agent traffic cluster-wide; quotas cap object counts. A noisy tenant is throttled without affecting others.

## 14. Audit, SIEM and risk

### 14.1 Audit events

Every sign-in, MFA step, access decision, session start and end, tunnel open and close (with bytes), admin change, policy change, agent token and request, device enrollment and posture change, SCIM operation, operator action and key operation is recorded with: actor (user/agent/device/connector/system), action, target, result (success/failure/denied/info), source IP, device, request ID, reason (the plain-language decision explanation), details, and risk context (risk score, auth strength, device posture, country, app sensitivity). Secrets are redacted before storage.

### 14.2 Tamper evidence

- **Append-only**: database triggers refuse UPDATE, DELETE and TRUNCATE; the app role cannot disable them.
- **Hash chain per tenant**: `hash = SHA-256(prev_hash ‖ canonical(event))`; *Verify integrity* (console or API) walks the chain in batches. Writers of one tenant are serialized by an advisory lock; concurrent events are **group-committed** (one transaction, one lock and one multi-row insert per batch of up to 200, sequence numbers assigned in chain order). An event written inside a change's own transaction stays atomic with it.
- **Anchors**: every hour the chain head is recorded and streamed off-box; `verify-anchor` proves a later rewrite even by a database superuser.
- **Monthly partitions**; operator-only **retention** archives months (gzip NDJSON + SHA-256), writes per-tenant checkpoints so the chain keeps verifying, refuses if a SIEM is behind or a chain is broken; archives are re-provable.

### 14.3 SIEM streaming

Destinations (Splunk HEC, JSON, NDJSON webhooks) receive every event in order, at least once, signed (`X-DNB-Signature: v1=HMAC(secret, "<ts>.<body>")`), with optional auth headers (encrypted). Delivery is leased per destination across replicas, retried with backoff, and failures alert (`audit.sink_failing`). Only public `https://` destinations are allowed (SSRF protection).

### 14.4 Risk

Open **risk signals** add to a user's risk score (low 10, medium 25, high 50, critical 80; capped at 100). Sources: repeated failed sign-ins, MFA brute force, passkey cloning, EDR alerts, user-risk webhooks, agent anomalies, and analysts (manual). Policies and guardrails use `maxRiskScore`; resolving a signal lowers the score on the next request.

---

# Part III — Security, data and operations

### 14.5 Email and alerts
- **Mail server per organization** (`email_settings`, Settings → Email): SMTP with a verified certificate, the password envelope-encrypted and tied to the server and username it was entered for. Public addresses and mail ports only, checked on the address actually connected to; internal relays need the operator's allowlist (`DNB_SMTP_ALLOWED_HOSTS`).
- **Invitations** are sent while the admin waits, with the link on screen as a fallback.
- **Alerts** (`alert_channels`, Settings → Alerts) read the audit log from a cursor, like a SIEM destination: emergency access, lockouts (`user.locked`), connectors, backups (a change of the installation's backup state becomes one audit event per organization) and policy requests. Channels are email, Slack and Teams; a webhook URL is a credential, so it is encrypted and write-only. Events during a pause are sent together: 2 minutes, or 15 after lockouts alone, since anyone can cause those. Emergency events never wait. Failures back off and are retried; a lease keeps replicas from sending twice.

### 14.6 Updates and diagnostics
- **Update check:** every release publishes `dnb-releases.json`, an Ed25519-signed list of releases, the oldest supported version and advisories. The API stores the last genuine one in `instance_state`, imported by a super admin or fetched from `DNB_UPDATE_URL`, and compares the running version with it. A new advisory for the running version becomes one audit event per organization, which the alert channels follow.
- **Diagnostics:** `diagnose-cli.ts report` inspects settings, database, keys, connectors and backups without the API; `scrub` removes secrets and personal data from logs. `infra/single-server/diagnostics.sh` makes one bundle of both.
- **Upgrades:** migrations only add, so two versions can run on one database; `tools/upgrade/drill.ts` tests that with the previous release on every change.

## 15. Security architecture

### 15.1 Controls at a glance

| Area | Controls |
|---|---|
| Authentication | scrypt; lockouts; single-use TOTP with per-account limits; WebAuthn passkeys; strict OIDC/SAML validation; SCIM never touches admins |
| Sessions & browsers | Opaque 256-bit tokens (hashed); `__Host-` cookies; CSRF double-submit + Origin checks; per-app origins; bound 3-hop launch; strict CSP (scripts `'self'` only); `frame-ancestors 'none'`; no referrer |
| Authorization | Default deny; deny overrides; guardrails; continuous verification; RLS; owner/admin separation |
| Input hygiene | zod validation on every route; control characters refused in all JSON bodies and names; parameterized SQL only; HTML escaping; raw request targets forwarded verbatim |
| Network | Outbound-only connectors with allowlists; link-local/metadata refused (control plane and connector, DNS-rebinding safe); SSRF-safe outbound fetches for IdP/SIEM; `TRUST_PROXY` hop-count semantics |
| Identity to apps | v2 signed headers binding identity, body hash, method, raw path, principal type |
| Agents | Opaque short-lived tokens, per-API rules with path canonicalization, delegation intersection, kill switches, auto-suspension |
| Devices | On-device keys, device CA, mTLS for agents and browsers, MDM/EDR signed webhooks with replay protection |
| Data | Envelope encryption with per-tenant keys; AAD-bound ciphertexts; crypto-shredding; backups useless without the KEK |
| Availability | Per-IP, per-session, per-app-session, per-agent and per-tenant budgets (cluster-wide); body limits; timeouts; flow control |
| Audit | Append-only, hash-chained, anchored, streamed, partitioned with verifiable retention |
| Operations | Startup refuses insecure production config; metrics token; internal endpoints HMAC'd and refused when they arrive through a proxy (`X-Forwarded-For`) |

### 15.2 Threat model

[threat-model.md](threat-model.md) lists the attack scenarios (A1–A75) with mitigations and the tests that prove them, plus residual risks (R1–R16). Every finding of the security reviews has a regression test (`tests/security/*`).

## 16. Key management

```
KEK provider (env key, or HashiCorp Vault Transit; AWS/GCP KMS via the KeyProvider interface)
  └── per-tenant DATA KEYS, versioned, stored only wrapped (table data_keys, RLS)   + one system data key
        └── AES-256-GCM secrets:  v2.<dataKeyId>.<iv>.<tag>.<ciphertext>,  AAD = "<dataKeyId>|<purpose>"
```

- **Encrypted fields**: MFA seeds, IdP client secrets, device-CA private keys, SIEM auth headers and signing secrets, the mail server password, Slack and Teams webhook URLs, integration webhook secrets, app signing secrets. The system key protects the OIDC state cookie and derives the replica-to-replica HMAC key.
- **Binding**: a ciphertext can't be moved to another field (AAD) or opened in another tenant (key ownership check).
- **Performance**: unwrapped keys cached 10 minutes; KMS calls stay off the hot path.
- **Rotation**: KEK rotation re-wraps data keys only; tenant key rotation (operator or the tenant's super admin) creates a new version and re-encrypts that tenant's secrets. The old key is retired, and a leased sweep re-encrypts stragglers and destroys it once unreferenced after a 10-minute grace period (safe with many replicas).
- **Crypto-shredding**: suspended tenants only, slug confirmation, audited.
- **Legacy** v1 secrets are upgraded automatically at startup.
- Tools: `npm run keys -- status | migrate-legacy | rotate-kek | rotate-tenant <id>`; operator API `/platform/v1/keys…`.

## 17. Data model

Main tables (PostgreSQL; all customer tables carry `tenant_id` and are under forced RLS):

| Area | Tables |
|---|---|
| Tenancy | `tenants` (status, plan, quotas, settings), `tenant_domains`, `organizations`, `onboarding_steps` |
| Identity | `users`, `groups`, `group_memberships` (source local/idp/scim), `roles`, `role_assignments`, `identity_providers`, `scim_tokens`, `webauthn_credentials`, `webauthn_challenges`, `saml_requests`, `user_sessions` |
| Devices | `devices` (facts, posture, MDM fields, cert fingerprint + previous for grace, token hashes), `device_posture_checks` (history), `device_enrollments` (codes, claim links), `tenant_device_cas`, `signal_integrations`, `webhook_nonces` |
| Apps & access | `applications`, `connector_groups`, `connectors`, `policies`, `policy_bindings`, `access_sessions` (launch codes, nonce, app/tunnel token hashes) |
| Agents | `agents`, `agent_credentials`, `agent_tokens`, `agent_delegations` |
| Audit & risk | `audit_events` (monthly partitions), `audit_checkpoints`, `audit_sinks`, `risk_signals` |
| Platform | `data_keys`, `replicas`, `connector_presence`, `job_leases`, `rate_counters`, `email_settings`, `alert_channels`, `instance_state`, `backup_runs`, `schema_migrations` |

Conventions: ids are prefixed random 128-bit (`usr_…`, `app_…`); every secret or token is stored hashed (SHA-256) or envelope-encrypted, never in clear; soft deletes (`deleted_at`) where history matters; forward-only migrations.

## 18. Performance and scalability

### 18.1 Measured (one 2-vCPU VM hosting API, connector, load generator and PostgreSQL together)

| Scenario | Result |
|---|---|
| Portal app list (policy evaluated per app) | 391 req/s, p50 48 ms |
| Proxied 1 KB pages, 50 concurrent users | 1,390 req/s, p50 30 ms |
| Proxied 1 KB pages, 200 concurrent users | 1,424 req/s, p50 128 ms |
| Downloads (1–32 MB) | 93–101 MB/s, no size limit |
| Uploads (2 MB) | 190 MB/s |
| Native TCP stream | ~107 MB/s |

History and methodology: [perf/baseline.md](perf/baseline.md); re-run with `npm run loadtest`.

### 18.2 What makes it scale

- **Authorization cache**: sessions, user facts, policies, settings, risk, app lookups and decisions are cached briefly; database triggers `NOTIFY` every replica on security-relevant changes, so revocation stays instant (proven by tests, including across replicas).
- **Streaming data path** with bounded memory per stream; per-principal keep-alive pools.
- **Stateless replicas**: add replicas behind the load balancer; connectors can attach to any of them.
- **Cluster-wide budgets** with one batched database write per replica per second.
- **Partitioned audit log** with batched verification and retention.

### 18.3 Sizing guidance (1,000 employees)

2–3 API replicas (2 vCPU / 4 GB) for availability, a managed PostgreSQL HA instance (2–4 vCPU / 8–16 GB), 2 connectors per network location. Capacity headroom is large; the API is CPU-bound, so scale out by adding replicas.

## 19. Deployment and operations

### 19.1 Topology

- **Single server** (`infra/single-server`, Docker Compose): Caddy with on-demand Let's Encrypt certificates (approved per hostname by `GET /tls/ask`, answered only on the private network) → one API replica → PostgreSQL. Step by step in [install.md](install.md).
- **Kubernetes** (Helm `infra/helm/dnb-platform`): N API replicas, ingress for the console host and the wildcard apps domain (long-lived WebSockets; no nginx snippet annotations, which ingress-nginx rejects by default: the API itself refuses `/internal/` and token-less `/metrics` arriving through the ingress), optional device mTLS on the ingress (`deviceMtls`).
- **Database**: managed PostgreSQL with point-in-time recovery; migrations run at startup, serialized across replicas by an advisory lock (first-run bootstrap too); the app user must be able to `SET ROLE dnb_app`.
- **Secrets**: `DNB_ENCRYPTION_KEY` (or Vault settings), `DATABASE_URL`, `DNB_PLATFORM_TOKEN`, `DNB_METRICS_TOKEN`.
- **DNS/TLS**: console hostname + wildcard `*.apps…` certificate (prefer a separate registrable domain for apps).
- **Connectors**: Helm `infra/helm/dnb-connector` or Docker in each customer network.

### 19.2 Observability

- Health: `/healthz`, `/readyz`.
- Metrics (`/metrics`, token or private source IPs): access decisions by outcome/sensitivity, denials by reason, policy evaluation latency, connector status, tunnel requests, sign-in failures, audit events, HTTP latency/errors, process stats. Alert rules in `infra/observability/prometheus-alerts.yaml`.
- Logs: structured JSON (pino) with request and trace ids, secrets redacted.
- Tracing: W3C `traceparent` propagation.

### 19.3 Runbooks (summary)

| Situation | Action |
|---|---|
| Connector offline | Check host outbound 443; restart; deploy a second connector in the group |
| Deny spike | Audit log filtered by `access.denied`; compare with recent policy/posture changes; use monitor mode for rollouts |
| Account compromise | Disable user / "sign out everywhere"; raise risk signal; review audit |
| Agent misbehaving | Disable the agent; or the tenant **kill switch**; review its activity page |
| Customer non-payment | Operator suspend (instant), reactivate later |
| Customer leaves | Suspend → export audit → crypto-shred |
| Alerts not arriving | Settings → Email / Alerts show the last error; send a test; alerts wait and are retried |
| SIEM failing | Fix destination; delivery resumes from the cursor; retention refuses until caught up |
| Audit integrity alarm | Verify chain and anchors; compare with SIEM copy |
| Key rotation | KEK: new key + previous list → `rotate-kek` → remove old; tenant: Settings → Data encryption → Rotate |
| Audit retention | `npm run audit -- retain --months 13 --archive-dir …` (owner role); copy archives to WORM storage |
| Disaster recovery | PITR restore; quarterly `npm run dr-drill`; never store the KEK with backups |

---

# Part IV — Onboarding guides

## 20. Platform operator: adding an organization

Only for deployments that serve several organizations. A typical self-hosted install has one, created on first start (see [install.md](install.md)).

**Before you start**: the platform is deployed (§19), `DNB_PLATFORM_TOKEN` is set, and you know the customer's organization name, a short name (slug, e.g. `acme`), the first administrator's email and their email domain(s).

1. **Create the tenant**
   ```bash
   curl -s -X POST https://access.example.com/platform/v1/tenants \
     -H "Authorization: Bearer $DNB_PLATFORM_TOKEN" -H 'content-type: application/json' \
     -d '{"name":"Acme Corp","slug":"acme","adminEmail":"it-admin@acme.com",
          "domains":["acme.com"],"quotas":{"maxUsers":1200,"requestsPerMinute":60000}}'
   ```
   The response contains `adminInviteUrl` (one-time, 72 h) and `loginUrl` (`/login?org=acme`).
2. **Send the invite link** to the customer's administrator over a trusted channel (not in a public ticket).
3. **Domains**: either pre-verify them (`"domainsVerified": true`, after confirming ownership out of band) or let the customer verify via DNS TXT in Settings (preferred). Once verified, users sign in with their email alone.
4. **Device mTLS (optional)**: if the customer will require browser certificates, export the CA bundle after their first device enrolls (`GET /platform/v1/device-cas.pem`) and update the ingress secret.
5. **Monitor**: `GET /platform/v1/tenants` shows usage (users, apps, connectors, devices, domains). Adjust quotas with `PATCH /platform/v1/tenants/:id`.
6. **Lifecycle**: suspend `{"status":"suspended","reason":"…"}`, reactivate `{"status":"active"}`, recover admin access `POST /platform/v1/tenants/:id/admin-invite`, rotate the tenant's key `POST …/rotate-key`, offboard with `POST …/crypto-shred` (suspended tenants only, slug confirmation).

## 21. Customer administrator: first-week setup

The console's **Admin → Onboarding** checklist tracks these steps from real state (a step turns green when the thing exists and works).

### Day 1 — Sign in and secure your account
1. Open the invite link, choose a strong password (≥ 12 characters). You land on **Security**: set up your authenticator app right away (the invitation vouches for you for 30 minutes).
2. **Security** (portal) → add a **passkey** (Touch ID, Windows Hello, security key) and/or set up an **authenticator app**. Your admin account should use phishing-resistant sign-in (a passkey).
3. **Settings → Organization**: confirm the name and support contact (shown to users when access is denied).
4. **Settings → Email domains**: add `acme.com`; publish the shown TXT record (name `_dnb-verify.acme.com`, value `dnb-domain-verification=…`, both with copy buttons) at your DNS provider; click **Verify**. Once verified, people sign in with their email alone. (Alternatively the operator pre-verifies the domain when provisioning, §20.)

### Day 1 — Connect your identity provider
5. **Identity providers → Add** and choose Okta, Entra ID, Google, generic OIDC, or SAML 2.0.
   - OIDC: paste the issuer URL → **Validate** → register the shown **Redirect URI** in your IdP → paste the client ID/secret.
   - SAML: paste the IdP metadata (or SSO URL + certificate) → copy the **ACS URL** and **SP entity ID** into your IdP.
6. **Claim mappings**: `email`, `name`, `groups`, `amr` (MFA). **Group mappings**: IdP groups → platform groups (create groups first: *Engineering*, *Finance*, *Contractors*, …).
7. **Test login** (no session is created; check that email, groups and auth strength look right) → **Enable**.
8. **Provisioning (recommended)**: on **Identity providers**, create a **SCIM token** (bind it to this IdP, so only that IdP can sign in the users it provisions) and configure it in Okta/Entra. Joiners appear, leavers are disabled instantly with all sessions ended.
9. Optional: **Settings → disable password sign-in** (SSO only). Every administrator first links their own account (**Portal → Security → Single sign-on**). Also create two sealed emergency accounts first (**Settings → Emergency access**, see [operations.md](operations.md#break-glass-access)).

### Day 2 — Connect a network location
10. **Connectors → New group** (e.g. "HQ Datacenter").
11. **Deploy connector** → copy the Docker/Helm command (token valid 1 hour, for N replicas) → run it on 2 hosts inside that network (outbound 443 only). The page shows them turning **healthy**.

### Day 2 — Publish your first application
12. **Applications → Add** (wizard):
    1. Type (web / SSH / database / Kubernetes / TCP).
    2. Internal address as seen from the connector (e.g. `gitlab.corp.internal:443`, protocol https).
    3. Owner.
    4. Sensitivity (pick honestly: critical requires passkeys and managed healthy devices).
    5. Connector group.
    6. Who gets access (creates a policy from a template).
    7. **Test connectivity**.
    8. Review → **Publish**.
13. The app gets its own address `https://gitlab.apps.example.com` (shown in the portal).

### Day 3 — Policies
14. **Policies → New**: start from a template or type *"Allow Engineering to access GitLab from managed healthy devices with MFA"*. Read **"Here's what I understood"**.
15. **Simulate** a real user (and an unhappy path: unmanaged device, password only).
16. **Preview impact** (who gains or loses access) → save, in **monitor mode** first if unsure; watch `policy.monitor_mismatch` events; then switch to enforce.
17. Add tenant-wide **deny** rules where needed (e.g. geo-block embargoed countries).

### Day 3–4 — Devices
18. **Settings → Device posture**: decide on managed, disk encryption, EDR, firewall (advisory), minimum OS versions, check-in freshness, device certificate.
19. Roll out the **device agent** (via your MDM, or users follow §23.3).
20. Mark corporate devices **managed** (device page) or connect MDM/EDR webhooks (**Devices → Integrations**); bind MDM serials (device page).
21. Optional, with ingress mTLS: **Require browsers to present the device certificate** (push device certificates to browsers via MDM first).

### Day 4 — Visibility
22. **Audit log** → review; **Verify integrity**.
23. **Audit log → Streaming** → add your SIEM (Splunk HEC / JSON / NDJSON) and verify delivery.
    **Settings → Email**, **Alerts by email** and **Alerts in Slack and Teams** → set them up and send a test to each.
24. **Risk signals**, **Access sessions** and **Overview** dashboards: learn what normal looks like.
25. Grant roles sparingly: `security_admin` for your security team, `app_owner` for app teams, `auditor` for compliance.

### Day 5 — Go live
26. Invite a pilot group; share the portal link; collect deny explanations users hit (they tell you exactly what to fix).
27. Optional: **Settings → Data encryption → Rotate** to start with a fresh key version; set up AI agents (§24).

## 22. Application owner

1. You are granted `app_owner` by an admin.
2. **Applications → Add** your app (it starts as a draft). You can only register apps you own.
3. **Test connectivity**; fix DNS or firewall from the connector's network if it fails.
4. Access: owners can't publish policies directly. **Request** a policy ("Allow Team X to access my app"); a security admin approves it under **Policies → Pending requests**.
5. **Trust identity headers in your app**: verify `X-DNB-Signature` with the app's signing secret (App detail → Signing secret; rotate if leaked). Code sample in §31.1. Authorize on `X-DNB-Group-Ids`; for agents check `X-DNB-Principal-Type`.
6. Once your app is live, changes to its address, connector group, type or sensitivity need a security admin (anti-retargeting).
7. Your **audit view** shows only events about your apps.

## 23. End user

### 23.1 First sign-in
1. Open the link from IT (or `https://access.example.com/login?org=<your org>`).
2. Enter your work email: you are sent to your company sign-in (SSO), or asked for your password.
3. If asked, complete MFA (your company's SSO MFA, a code from your authenticator app, or a passkey). Tip: on **Security**, set up an **authenticator app** (Google/Microsoft Authenticator, 1Password, Authy): click *Set up authenticator app*, scan the QR code, type the 6-digit code. Do it right after accepting your invitation; later you'll need a one-time **setup link** from IT (it proves it's really you). Then you can also add a **passkey** (fingerprint, face or PIN). Lost your phone? IT resets it and gives you a new setup link.

### 23.2 Opening apps
1. **My apps** shows the apps you may use, each with a status:
   - **Available**: click **Open**.
   - **Action required**: the tile says what to do (e.g. "Sign in with MFA", "Register this device").
   - **Unavailable**: the app is down, not your fault.
2. Web apps open at their own address (e.g. `https://gitlab.apps.example.com`).
3. If access is refused, the page says **why** and **what you can do**. Quote the request ID to IT if needed.

### 23.3 Registering your device (device agent)
1. **My device → Install the device agent → Get enrollment command**.
2. Install `dnb-agent` (IT usually does this for you), then run the shown command **on this computer** within 10 minutes:
   ```bash
   sudo dnb-agent enroll --url https://access.example.com --code dnbe_…
   ```
3. The agent opens a link in this computer's browser: it links this browser to the device. If it can't open a browser, copy the printed link into the browser **on the same computer** (or run `dnb-agent claim` later).
4. Start the service so it keeps checking in (`systemctl enable --now dnb-agent`, the macOS LaunchDaemon, or the Windows scheduled task).
5. If a check fails (e.g. disk encryption off), **My device** explains how to fix it; then re-check.
6. Your device may show **blocked** until IT marks it *managed*. That's expected.

### 23.4 Native TCP apps (SSH, databases)
1. Click **Open** on the app → copy the shown command:
   ```bash
   dnb connect bastion --code dnbc_… --local-port 2222 --url https://access.example.com
   ```
2. Connect your tool to `127.0.0.1:<port>` (e.g. `ssh -p 2222 you@127.0.0.1`). The tunnel only listens locally, and closes if your access changes.

### 23.5 Letting an AI agent work for you
1. **AI agents** → choose an agent your IT team set up → choose apps you use, what it may do (read / change things / TCP) and for how long → **Grant** (requires an MFA or passkey sign-in).
2. Give the agent the delegation id shown. It can never do more than you can, and only what you chose.
3. Revoke at any time; the agent stops immediately.

### 23.6 Troubleshooting

| Message | Fix |
|---|---|
| "This app requires MFA" | Sign out and in again with MFA, or use a passkey |
| "Your device is not registered" | §23.3 |
| "Disk encryption is turned off" | Turn on FileVault/BitLocker, then re-check |
| "Your device is not managed" | Ask IT to enroll it in device management |
| "Outside the allowed time window" | Try again during the allowed hours, or ask the app owner |
| "… needs your device" | Use the browser on the enrolled computer (certificate required) |
| "Too many requests" | Wait a minute |
| "Enter your organization" | Use the short name from IT's sign-in link (e.g. `acme`), or ask IT to verify your email domain |
| Lost the phone with your authenticator app | Ask IT to reset it (*Users → user → Reset authenticator*); open the setup link they give you and set up a new one |
| "Ask IT for a setup link" | Your first authenticator needs a one-time link from IT (*Users → you → MFA setup link*) |

## 24. Security admin: onboarding AI agents

1. **Agents → New agent**: name, purpose, type (AI agent / service account), token lifetime. **Store the client secret now**; it is shown once.
2. **Give access** (agent page): pick apps, HTTP methods, path prefixes (e.g. `/api/tickets`), optional source networks (CIDR), requests per minute, *only on behalf of a user*, and whether to log every request.
3. Hand the credentials to the agent's operator (secret manager). The agent obtains tokens:
   ```bash
   curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials https://access.example.com/oauth2/token
   curl -H "Proxy-Authorization: Bearer $ACCESS_TOKEN" https://tickets.apps.example.com/api/tickets?status=open
   ```
4. For assistants that act for people: enable *only on behalf of a user*; users delegate in the portal; the agent adds `delegation_id=…` when requesting tokens.
5. Watch the agent's **Recent activity**; tune rules. Denials show the exact reason (`API_NOT_ALLOWED`, `DELEGATION_SCOPE`, …).
6. Rotate credentials (add new → deploy → revoke old). Incidents: **Disable agent**, or the **Kill switch** for all agents. Auto-suspension alerts arrive as `agent_anomaly` risk signals.

## 25. Auditor

1. You are granted `auditor` (read-only everywhere).
2. **Audit log**: filter by user, action (`access.denied`, `agent.request`, `admin.setting_changed`, …), result, time; open an event for the full explanation and risk context.
3. **Verify integrity** (hash chain) and compare anchors with the SIEM copy.
4. Review **Policies** (descriptions in plain English), **Access sessions**, **Risk signals**, **Agents** (policies, delegations, activity) and **Devices**.
5. For retention questions, the operator can prove archived months with `npm run audit -- verify-archive <file>`.

---

# Part V — Reference

## 26. API overview

The OpenAPI 3 document is served at `/api/openapi.json` and interactive docs at `/api/docs`; [api.md](api.md) has the narrative reference. Groups:

| Group | Auth | Examples |
|---|---|---|
| Auth | none / session | `GET /api/auth/session`, `GET /api/auth/providers?org=&email=`, `POST /api/auth/login`, `POST /api/auth/mfa`, `POST /api/auth/logout`, `POST /api/auth/accept-invite`, passkeys (`/api/auth/passkeys/…`), OIDC (`/api/auth/oidc/:id/start`, callback), SAML (`/api/auth/saml/:id/start`, `/api/auth/saml/acs`, metadata) |
| Portal | session | `GET /api/portal/me`, `GET /api/portal/apps`, `POST /api/portal/apps/:id/access`, sessions, devices, `POST /api/portal/devices/enrollments`, `POST /api/portal/devices/claim`, `GET /api/portal/agents`, delegations |
| Users & groups | `users:*`, `groups:*` | `/api/users` (+ invite, roles, revoke-sessions), `/api/groups` (+ members) |
| Identity | `idp:*` | `/api/identity-providers` (+ test, enable), `/api/scim-tokens`, SAML metadata parsing |
| Applications | `apps:*` | `/api/apps` (+ test-connectivity, publish, rotate-secret, decommission, access overview) |
| Connectors | `connectors:*` | `/api/connector-groups` (+ enrollment token), `/api/connectors` |
| Policies | `policies:*` | `/api/policies` (+ templates, parse, simulate, impact, requests, approve/reject) |
| Devices | `devices:*` | `/api/devices` (+ managed/ownership/MDM serial, revoke, revoke-certificate, `ca.pem`), `/api/integrations` |
| Agents | `agents:*` | `/api/agents` (+ credentials, kill switch, delegations) |
| Audit & risk | `audit:*`, `risk:*` | `/api/audit` (+ verify, export, anchors, verify-anchor), `/api/audit/sinks` (+ test, flush), `/api/risk-signals` |
| Settings | `settings:*` | `/api/settings`, `/api/settings/domains` (+ verify), `/api/settings/encryption` (+ rotate), `/api/onboarding`, `/api/overview`, `/api/sessions` |
| OAuth (agents) | client credentials | `POST /oauth2/token`, `POST /oauth2/revoke` |
| Device agent | device token / code | `POST /api/device-agent/enroll`, `/checkin`, `/certificate`, `/claim-link` |
| Tunnel | code / tunnel token / agent token | `POST /api/tunnel/exchange`, `WS /api/tunnel/connect` |
| Connector protocol | connector secret | `POST /connector/v1/register`, `/heartbeat`, `GET /connector/v1/poll`, `POST /connector/v1/respond/:jobId`, `WS /connector/v1/stream` |
| SCIM | SCIM token | `/scim/v2/Users`, `/scim/v2/Groups`, ServiceProviderConfig |
| Webhooks | HMAC | `POST /hooks/v1/signals/:integrationId` |
| Operator | `DNB_PLATFORM_TOKEN` | `/platform/v1/tenants` (+ domains, admin-invite, rotate-key, crypto-shred), `/platform/v1/keys` (+ rotate-kek), `/platform/v1/device-cas.pem` |
| Internal | replica HMAC | `/internal/v1/dispatch`, `WS /internal/v1/stream` (blocked at the ingress) |
| Health | none / metrics token | `/healthz`, `/readyz`, `/metrics`, `/tls/ask` (on-demand TLS approval; private network only) |

Error envelope: `{"error": {"code": "...", "message": "...", "details"?: ..., "requestId": "..."}}`. 5xx responses never contain internals.

## 27. Configuration reference

| Variable | Default | Purpose |
|---|---|---|
| `NODE_ENV` | development | `production` enables all safety checks (refuses demo mode, http URLs, missing keys) |
| `DATABASE_URL` | embedded PGlite | PostgreSQL connection |
| `DNB_ENCRYPTION_KEY` | dev: generated | 32-byte base64 KEK (local provider) and legacy key |
| `DNB_ENCRYPTION_KEYS_PREVIOUS` | — | Old KEKs during rotation |
| `DNB_KMS_PROVIDER` | local | `local` or `vault-transit` (+ `DNB_VAULT_ADDR`, `DNB_VAULT_TOKEN`, `DNB_VAULT_TRANSIT_KEY`, `DNB_VAULT_TRANSIT_MOUNT`, `DNB_VAULT_NAMESPACE`) |
| `PUBLIC_URL`, `WEB_ORIGIN` | localhost; `WEB_ORIGIN` defaults to `PUBLIC_URL`'s origin in production | Console URL / allowed browser origin (https in production) |
| `DNB_APPS_DOMAIN` | apps.localhost | Apps are served at `<alias>.<domain>` |
| `DNB_WEB_DIST` | — | Serve the built console from the API |
| `TRUST_PROXY` | false | `true` = exactly one proxy hop; number = hops; or CIDR list |
| `DNB_CLIENT_CERT_HEADER` | — | Header with the ingress-verified client certificate (device and browser mTLS) |
| `DNB_GEO_HEADER` | — | Country header set *and overwritten* by your edge |
| `DNB_PLATFORM_TOKEN` | — | Operator API bearer (≥ 32 chars); absent = operator API disabled |
| `DNB_METRICS_TOKEN` | — | `/metrics` bearer; absent = private source IPs only |
| `DNB_INTERNAL_URL` | — | This replica's internal URL (enables multi-replica forwarding) |
| `SESSION_TTL_MINUTES` / `SESSION_IDLE_MINUTES` | 720 / 60 | Portal session lifetimes |
| `ACCESS_SESSION_MINUTES` | 60 | App session lifetime |
| `DNB_REVERIFY_SECONDS` | 30 | Decision reuse per app session and action |
| `DNB_AUTH_CACHE_SECONDS` | 15 | Authorization cache TTL (invalidated instantly by NOTIFY) |
| `DNB_RATE_LIMIT_PER_MINUTE` | 6000 | Per source IP |
| `DNB_SESSION_RATE_PER_MINUTE` | 1200 | Per console session (cluster-wide) |
| `DNB_SIGNIN_IP_PER_MINUTE` / `DNB_SIGNIN_ACCOUNT_PER_MINUTE` | 300 / 10 | Sign-in per source IP / per (IP, account) |
| `DNB_SIGNIN_DISCOVERY_MISSES_PER_MINUTE` | 30 | Discovery lookups finding no organization, per IP |
| `DNB_IMPACT_MAX_EVALUATIONS` | 20000 | Cap for one policy impact analysis |
| `DNB_APP_SESSION_RATE_PER_MINUTE` | 6000 | Per app session (cluster-wide) |
| `DNB_AGENT_RATE_PER_MINUTE` | 600 | Default per-agent budget |
| `DNB_AGENT_DENY_THRESHOLD` | 20 | Denials in 5 min before automatic agent suspension |
| `DNB_MAX_UPLOAD_MB` | 1024 | Largest proxied upload |
| `DNB_UPSTREAM_IDLE_SECONDS` | 120 | Upstream silence before 504 |
| `DNB_AUDIT_ANCHOR_MINUTES` | 60 | Audit anchor interval |
| `CONNECTOR_OFFLINE_SECONDS` | 45 | Heartbeat timeout |
| `DNB_BOOTSTRAP_ADMIN_EMAIL` / `DNB_BOOTSTRAP_ORG_NAME` | — | First-run tenant and admin invite (single-tenant installs) |
| `DNB_DEMO_MODE` | on outside production | Demo data and helpers; refused in production |
| `LOG_LEVEL`, `PORT`, `HOST` | info, 8080, 127.0.0.1 | |

Agent (`dnb-agent`): `DNB_AGENT_STATE_DIR`, `DNB_AGENT_EDR_PROCESSES`. Connector: `DNB_CONTROL_PLANE_URL`, `DNB_ENROLLMENT_TOKEN`, `DNB_STATE_DIR`, `DNB_CONNECTOR_NAME`, `DNB_ALLOW_LINK_LOCAL` (appliances only).

## 28. Error codes and user-facing messages

| Code | HTTP | Typical cause |
|---|---|---|
| `VALIDATION_FAILED` | 400 | Invalid input (field errors in `details.fields`) |
| `ORGANIZATION_REQUIRED` | 400 | Sign-in needs the organization slug |
| `UNAUTHENTICATED` / `INVALID_CREDENTIALS` / `MFA_REQUIRED` | 401 | Not signed in / wrong credentials / MFA step pending |
| `CSRF_FAILED` | 403 | Missing/mismatched CSRF token or foreign Origin |
| `FORBIDDEN` | 403 | Missing permission |
| `REAUTH_REQUIRED` | 403 | Needs a fresh, stronger sign-in (e.g. passkey management, delegation) |
| `ACCESS_DENIED` / `DEVICE_POSTURE_FAILED` | 403 | Policy decision (reasons and remediation in `details`) |
| `TENANT_SUSPENDED` | 403 | Organization suspended by the platform operator |
| `QUOTA_EXCEEDED` | 403 | Plan limit (`details.quota`, `limit`, `current`) |
| `NOT_FOUND` | 404 | Unknown or other-tenant object (indistinguishable by design) |
| `CONFLICT` | 409 | Duplicate name/alias/domain, replayed webhook |
| `RATE_LIMITED` | 429 | IP, session, app-session, agent or tenant budget |
| `UPSTREAM_ERROR` | 502 | IdP or app error |
| `CONNECTOR_UNAVAILABLE` | 503 | No healthy connector for the app |
| `INTERNAL` | 500 | Unexpected; quote the request ID |

Policy reason codes (in decisions): `NOT_ENTITLED`, `EXPLICIT_DENY`, `MFA_REQUIRED`, `STEP_UP_REQUIRED`, `DEVICE_NOT_REGISTERED`, `DEVICE_UNMANAGED`, `DEVICE_POSTURE_FAILED`, `LOCATION_BLOCKED`, `OUTSIDE_TIME_WINDOW`, `RISK_TOO_HIGH`, `SESSION_TOO_OLD`, `SENSITIVITY_GUARDRAIL`, `APP_NOT_PUBLISHED`, `USER_DISABLED`, `CONNECTOR_UNAVAILABLE`; agents also `AGENT_DISABLED`, `AGENTS_SUSPENDED`, `API_NOT_ALLOWED`, `IP_NOT_ALLOWED`, `DELEGATION_REQUIRED`, `DELEGATION_SCOPE`, `DELEGATOR_INACTIVE`, `DELEGATOR_NOT_ENTITLED`.

## 29. Testing and quality strategy

| Layer | What | Where |
|---|---|---|
| Unit | Policy engine (people and agents), posture, CIDR, path canonicalization, natural-language parser, collectors for Linux/macOS/Windows | `packages/policy`, `apps/agent` |
| API integration | Every feature end to end over HTTP against an in-memory PostgreSQL (PGlite), and the same suite against **real PostgreSQL** (`make test-pg`) | `tests/api`, `tests/security` |
| Security regression | Tests for the attack scenarios (A1–A75); RLS proof with a deliberately vulnerable route; cross-tenant sweep over every route; review suites (pentest, review3, browser-cert, keys, audit retention, auth cache, rate limits) | `tests/security` |
| Data path | Real connector + upstreams: 32 MB byte-exact downloads, streamed uploads, flow control, head-of-line isolation, per-principal pools, end-to-end TLS, agent TCP tunnels | `apps/connector/src/*.test.ts` |
| Browser E2E | Playwright + Chromium against the full stack: sign-in with MFA, every admin section, app launch through the connector, deny explanations, passkeys, TCP tunnels, agents UI, **browser mTLS with the device certificate** | `tests/e2e` |
| Web unit | React components and flows | `apps/web` |
| Performance | Load test with separate processes over real HTTP | `npm run loadtest` |
| Resilience | Disaster-recovery drill (backup → restore → verify) | `npm run dr-drill` |
| Static | TypeScript strict type-check, YAML validation, `npm audit` | `make lint`, CI |

The backend suites run on both PGlite and real PostgreSQL.

## 30. Limitations, residual risks and roadmap

**Not built yet (product gaps):**
- **OAuth sign-in for mail servers** (email uses SMTP with a username and password, or a relay).
- **MDM/EDR vendor adapters** (Intune, Jamf, CrowdStrike): the platform accepts signed webhooks; vendors need a small adapter.
- **AWS/GCP KMS** providers (interface ready; Vault Transit supported).
- **OS key-store integration** in the device agent (Keychain, Windows store, NSS) and hardware-backed keys (TPM / Secure Enclave); **signed native agent builds**.
- **Remote browser isolation** (today: restricted read-only mode).
- **DPoP / mTLS-bound agent tokens** (tokens are bearer, short-lived and checked per request).
- Regional data-plane brokers / PoPs; multi-node load validation.

**Residual risks** (see [threat-model.md](threat-model.md)): R2 (agent-reported facts on unmanaged devices), R5 (plaintext HTTP inside customer networks for `http` apps), R8 (isolation is restricted mode), R12 (agent bearer tokens; per-replica auto-suspension counters), R13 (local KEK in the environment), R14 (software device keys, Node-based agent), R15 (browser binding without OS key-store integration), R16 (MFA setup links are only as safe as the channel IT uses to deliver them).

**External dependencies** for an enterprise rollout (cloud hosting, managed PostgreSQL, DNS/TLS, IdP, MDM/EDR, SIEM, email, signing certificates, pentest, SOC 2): [future-work-and-dependencies.md](future-work-and-dependencies.md).

## 31. Appendices

### 31.1 Verifying identity headers in an app (Node.js)

```js
import { createHmac, createHash, timingSafeEqual } from 'node:crypto';

export function verifyDnb(req, rawBody, secret) {
  const h = (k) => req.headers[k] ?? '';
  if (h('x-dnb-header-version') !== '2') return null;
  if (Math.abs(Date.now() / 1000 - Number(h('x-dnb-timestamp'))) > 60) return null;      // freshness
  const bodySha = h('x-dnb-content-sha256');
  if (bodySha !== 'UNSIGNED-PAYLOAD' && bodySha !== createHash('sha256').update(rawBody ?? '').digest('hex')) return null;
  const canonical = [h('x-dnb-timestamp'), h('x-dnb-user-id'), h('x-dnb-user-email'), h('x-dnb-group-ids'), h('x-dnb-groups'),
    h('x-dnb-auth-strength'), h('x-dnb-access'), h('x-dnb-session'), req.method, req.url /* raw path + query */, bodySha,
    h('x-dnb-principal-type'), h('x-dnb-agent-id')].join('\n');
  const expected = 'v2=' + createHmac('sha256', secret).update(canonical).digest('hex');
  const got = Buffer.from(h('x-dnb-signature'));
  if (got.length !== expected.length || !timingSafeEqual(got, Buffer.from(expected))) return null;
  return {
    principal: h('x-dnb-principal-type'), userId: h('x-dnb-user-id'), email: h('x-dnb-user-email'),
    groupIds: h('x-dnb-group-ids').split(',').filter(Boolean),
    groups: h('x-dnb-groups').split(',').filter(Boolean).map(decodeURIComponent),
    agentId: h('x-dnb-agent-id') || null, access: h('x-dnb-access'),
  };
}
```

### 31.2 Python (Flask) equivalent

```python
import hmac, hashlib, time
from urllib.parse import unquote

def verify_dnb(request, secret: bytes):
    h = lambda k: request.headers.get(k, '')
    if h('X-DNB-Header-Version') != '2' or abs(time.time() - float(h('X-DNB-Timestamp') or 0)) > 60:
        return None
    body_sha = h('X-DNB-Content-SHA256')
    if body_sha != 'UNSIGNED-PAYLOAD' and body_sha != hashlib.sha256(request.get_data()).hexdigest():
        return None
    raw_target = request.environ.get('RAW_URI') or request.full_path.rstrip('?')
    canonical = '\n'.join([h('X-DNB-Timestamp'), h('X-DNB-User-Id'), h('X-DNB-User-Email'), h('X-DNB-Group-Ids'),
        h('X-DNB-Groups'), h('X-DNB-Auth-Strength'), h('X-DNB-Access'), h('X-DNB-Session'), request.method,
        raw_target, body_sha, h('X-DNB-Principal-Type'), h('X-DNB-Agent-Id')])
    expected = 'v2=' + hmac.new(secret, canonical.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, h('X-DNB-Signature')):
        return None
    return {'email': h('X-DNB-User-Email'), 'groups': [unquote(g) for g in h('X-DNB-Groups').split(',') if g]}
```

### 31.3 Example policies

People (critical app, strongest controls):
```json
{ "name": "Finance → Payroll", "effect": "allow", "subjects": { "groups": ["grp_finance"] },
  "targets": { "applications": ["app_payroll"] },
  "conditions": { "minAuthStrength": "phishing_resistant", "device": "healthy", "requireManagedDevice": true,
                  "timeWindow": { "days": [1,2,3,4,5], "startHour": 7, "endHour": 20, "timezone": "Europe/Berlin" } } }
```

Agent (read-only ticket triage, on behalf of users, from the bot network, 120 req/min):
```json
{ "name": "Support copilot → tickets", "effect": "allow", "subjects": { "agents": ["agt_…"] },
  "targets": { "applications": ["app_tickets"] },
  "conditions": { "apiRules": { "methods": ["GET"], "pathPrefixes": ["/api/tickets", "/api/search"] },
                  "sourceIpRanges": ["10.40.0.0/16"], "delegatedOnly": true },
  "obligations": { "requestsPerMinute": 120, "logRequests": "all" } }
```

Tenant-wide geo block (deny unless outside embargoed countries):
```json
{ "name": "Block embargoed locations", "effect": "deny", "subjects": { "everyone": true }, "targets": { "all": true },
  "conditions": { "blockedCountries": ["KP", "IR", "SY", "CU"] } }
```

### 31.4 Sending an MDM compliance event

```bash
BODY='{"events":[{"type":"device.compliance","device":{"serialNumber":"C02XK1ABJG5H"},"managed":true,"compliant":true}]}'
TS=$(date +%s)
SIG="v1=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$INTEGRATION_SECRET" -hex | sed 's/^.* //')"
curl -X POST "https://access.example.com/hooks/v1/signals/$INTEGRATION_ID" \
  -H 'content-type: application/json' -H "X-DNB-Timestamp: $TS" -H "X-DNB-Signature: $SIG" -d "$BODY"
```

### 31.5 Agent on behalf of a user

```bash
# token for Alice's delegation, then a call to an internal API (the API keeps its own Authorization header)
TOKEN=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d delegation_id=dlg_… \
        https://access.example.com/oauth2/token | jq -r .access_token)
curl -H "Proxy-Authorization: Bearer $TOKEN" -H "Authorization: Bearer $APP_API_KEY" \
     https://tickets.apps.example.com/api/tickets?assignee=me
```

### 31.6 Glossary of audit actions (selection)

`auth.login`, `auth.mfa_challenge`, `access.allowed`, `access.denied`, `access.challenge`, `access.browser_certificate_refused`, `session.started`, `session.terminated`, `session.launch_mismatch`, `tunnel.opened`, `tunnel.closed`, `user.*`, `group.*`, `app.*`, `policy.*`, `policy.monitor_mismatch`, `device.registered`, `device.enrolled`, `device.browser_bound`, `device.certificate_issued|renewed|revoked`, `connector.*`, `idp.*`, `agent.created|token_issued|request|disabled|auto_suspended|kill_switch_on|delegation_granted|delegation_revoked`, `tenant.created|suspended|reactivated|domain_verified|key_rotated|crypto_shredded`, `admin.setting_changed`, `integration.*`.
