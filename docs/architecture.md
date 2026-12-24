# Architecture

How DNB is built and why. For engineers and security reviewers. If you are new, read [How it works](how-it-works.md) first.

**Contents**

- **Overview:** [Goals](#goals) · [The system](#the-system) · [Components](#components) · [Trust boundaries](#trust-boundaries)
- **How a request travels:** [Web apps](#opening-a-web-app) · [SSH, databases and other TCP](#opening-a-tcp-app) · [The data path](#the-data-path)
- **Subsystems:** [Sign-in](#sign-in) · [Sessions](#sessions) · [Decisions](#decisions) · [Devices](#devices) · [Connectors](#connectors) · [AI agents](#ai-agents) · [Several organizations](#several-organizations) · [Audit log](#audit-log) · [Alerts and updates](#alerts-updates-and-diagnostics) · [Encryption](#encryption)
- **Running it:** [Data](#data) · [Replicas](#several-replicas) · [Performance](#performance) · [When something fails](#when-something-fails)
- **Why:** [Decisions we made](#decisions-we-made) · [What is missing](#what-is-missing)

## Goals

In order of priority. When two conflict, the first wins.

1. **Secure by default.** Nothing is reachable without a rule that allows it. Production refuses to start with an unsafe configuration.
2. **Explainable.** Every decision says why, in words a person understands, and what they can do.
3. **Continuously checked.** Permission isn't given once. A change takes effect with the next request.
4. **No way in.** Private networks only make outgoing connections.
5. **Easy to run.** One service and one PostgreSQL database. No message broker, no cache server.

## The system

```mermaid
flowchart TB
  subgraph Internet
    BR["Browser"]
    CLI["dnb client"]
    AG["AI agent"]
    DEV["Device agent"]
    IDP["Identity provider"]
  end
  subgraph CP["Control plane (apps/api), 1 or more replicas"]
    WEB["Console and portal"]
    AUTH["Sign-in<br/>password, passkey, OIDC, SAML, SCIM"]
    POS["Devices<br/>state and certificates"]
    PDP["Policy engine"]
    PEP["Access broker<br/>app proxy and tunnels"]
    AUD["Audit log"]
    HUB["Connector hub"]
  end
  PG[("PostgreSQL<br/>row-level security")]
  subgraph NET["Private network"]
    CON["Connectors"]
    APP["Apps"]
  end
  BR -->|"access.example.com"| WEB
  BR -->|"wiki.apps.example.com"| PEP
  CLI -->|WebSocket| PEP
  AG -->|"OAuth token"| PEP
  DEV -->|"state, every 5 min"| POS
  AUTH <--> IDP
  WEB --> AUTH
  WEB --> PDP
  PEP --> PDP
  POS --> PDP
  PEP --> HUB
  PEP --> AUD
  CP --- PG
  CON ==>|"outgoing HTTPS + WebSocket"| HUB
  CON --> APP
```

The control plane decides (*policy decision point*) and enforces (*policy enforcement point*) in one process. All state is in PostgreSQL, so any replica can serve any request.

## Components

| Component | Code | Task |
|---|---|---|
| Gateway (one server) | `apps/gateway` | HTTPS: gets certificates for the console and the apps, and passes requests to the control plane. On Kubernetes, Envoy Gateway does this |
| Control plane | `apps/api` | Every API, sign-in, decisions, the app proxy, tunnels, background jobs. Also serves the console |
| Console and portal | `apps/web` | React app for administrators and everyone else |
| Policy engine | `packages/policy` | Pure functions without I/O: decisions for people and for agents, device state, sentences to rules |
| Shared model | `packages/shared` | Types, roles and permissions, error codes |
| Connector | `apps/connector` | Outgoing link from a private network |
| TCP client | `apps/cli` (`dnb`) | Local port for SSH, databases and so on |
| Device agent | `apps/agent` (`dnb-agent`) | Reads the state of a computer, holds its certificate |
| Deployment | `infra/` | Compose, Helm, backup image, alert rules |

**Technology:** TypeScript on Node.js, Fastify, PostgreSQL 16 or later, React with Vite and Tailwind, zod for validation and the generated API document. No ORM: SQL is written by hand with parameters only.

## Trust boundaries

1. **Internet and control plane.** Everything that arrives is untrusted.
2. **Console and apps.** Each web app has its own origin, so a hostile app can't read the console's cookies or use its API.
3. **Control plane and private network.** Connectors dial out. They keep their own list of allowed targets and refuse anything else, even from the control plane.
4. **Organization and organization.** Checked in the code and again by the database.
5. **Application and database.** The application runs as a role that can't change tables or edit the audit log.
6. **Replica and replica.** Internal calls are signed, and refused if they came through the proxy.
7. **Control plane and master key.** The key is outside the database: in the environment or in HashiCorp Vault.

What could go wrong at each boundary, and what stops it: [Threat model](threat-model.md).

---

## Opening a web app

```mermaid
sequenceDiagram
  autonumber
  actor A as Alice's browser
  participant C as Console origin
  participant P as App origin<br/>wiki.apps.example.com
  participant E as Policy engine
  participant K as Connector
  participant W as Wiki
  A->>C: Open "Wiki" in the portal
  C->>E: Alice + her device + context + the app
  E-->>C: allowed, with reasons (written to the audit log)
  C-->>A: launch code, valid 60 seconds
  A->>P: start with the code
  P-->>A: one-time cookie, back to the console
  A->>C: confirm (must still be Alice)
  C-->>A: second code, tied to that cookie
  A->>P: finish
  P-->>A: session cookie for this app only
  loop every request
    A->>P: GET /page
    P->>E: still allowed?
    P->>K: stream to wiki:443
    K->>W: request + signed identity headers
    W-->>P: response, through the connector
    P-->>A: page
  end
```

**Why the detour in steps 5 to 10?** So that a launch link someone forwards, or tricks you into opening, can't put you into *their* session. The code is tied to the same person and the same browser.

**On every request** the broker checks the app session, the portal session behind it, the browser's certificate if required, and the decision. A decision is reused for at most 30 seconds per session and action, and dropped at once when anything relevant changes. If the answer becomes no, the session ends and the person sees why. A write refused by a read-only rule doesn't end the session.

**What the app receives.** The broker removes its own cookies and any `X-DNB-*`, `Authorization` and `X-Forwarded-*` headers from the browser, and adds [signed identity headers](guides/application-owners.md#4-know-who-is-calling-in-your-app).

## Opening a TCP app

```mermaid
sequenceDiagram
  autonumber
  actor A as Alice
  participant P as Portal
  participant D as dnb on her computer
  participant B as Broker
  participant K as Connector
  A->>D: dnb connect proddb
  D-->>A: a link with the hash of its secret
  A->>P: open the link: "Production database"
  P-->>A: a code for that dnb (once, 5 minutes)
  A->>D: type the code
  D->>B: the code and its secret, for a credential
  D->>D: listen on 127.0.0.1 only
  A->>D: psql -h 127.0.0.1
  D->>B: WebSocket
  B->>B: decide again
  B->>K: stream to db:5432
  loop every 30 seconds
    B->>B: still allowed? If not, close
  end
```

If the database can't be asked for a moment, a tunnel survives two failed checks and closes at the third.

## The data path

For web apps the broker speaks HTTP, and TLS for `https` apps, **to the app itself**. The connector only relays bytes to an allowed address. So:

- For `https` apps the connector never sees plain text. The app's certificate is checked by the broker.
- Responses have no size limit. Uploads stream too, up to `DNB_MAX_UPLOAD_MB`.
- The request target is passed on exactly as the browser sent it, without decoding. Ambiguous paths can't be read differently by DNB and the app.
- Connections to apps are pooled **per person**, never shared. Some apps tie the login to the connection.

Every connector keeps one WebSocket to the control plane, and all streams share it. Each stream has its own 512 KiB window: the receiver confirms what it has used. One slow download therefore can't stall the others, and memory per stream is bounded. While that channel is down, web requests go through long polling instead, with answers up to 10 MiB and requests up to 1 MiB; larger ones are refused until it is back. Frame by frame: [Connector protocol](connector-model.md).

---

## Sign-in

| Method | Essentials |
|---|---|
| Password | scrypt. Same answer and timing for unknown people. 5 failures lock the account for 15 minutes, except in browsers where the person has signed in before: those have their own count, so strangers can't lock anyone out. Few checks run at a time, known browsers first |
| Authenticator app | Each code works once. Wrong codes are counted per account, across attempts |
| Passkey | Checks the person, not just the key (user verification). Resistant to phishing. Cloned keys are detected by their counter |
| OpenID Connect | Authorization code with PKCE, `state` and `nonce` in an encrypted cookie. Signature, issuer, audience and expiry are checked; `none` and shared-secret algorithms are refused |
| SAML 2.0 | Only answers to our own requests, each once, and only in the browser that asked. Assertions must be signed |
| SCIM 2.0 | Creates, changes and disables accounts. Never administrators |
| Emergency account | Password and code from a sealed envelope, at most 60 minutes, and everyone is told |

**The first authenticator app needs more than a password.** Otherwise a thief with a password could enroll their own phone. Accepted are the invitation (for 30 minutes), a one-time link from another administrator, or a recent strong sign-in.

**Which account does a provider's answer belong to?** The provider and its subject decide, not the email address. An address links an existing account only once, and only if the provider vouches for it. Administrators are never linked this way: they prove both sides themselves, with a recent MFA sign-in here and a sign-in there with the same address.

**Sign-in strength** is *password*, *MFA* or *phishing-resistant*. For single sign-on it comes from the provider's `amr` claim or authentication context.

## Sessions

Tokens are 256 random bits. The database stores only their hash. Cookies are host-only, not readable by scripts, and named `__Host-…` over https. Every change needs a token from a second cookie and the right origin (CSRF protection).

A portal session lasts at most 12 hours, or 1 hour without use. Signing out, disabling the person, revoking the device or suspending the organization ends it, and everything opened from it.

## Decisions

The [policy engine](policy-model.md) gets the person, the device, the context and the app, and returns an outcome, reasons, fixes and a trace for administrators. It has no I/O and takes well under a millisecond.

1. The app's sensitivity adds minimum requirements to every allow rule. The stricter value wins.
2. A matching deny rule blocks unless all its conditions are met.
3. A fully met allow rule grants access.
4. Otherwise: no. The closest rule explains what was missing.

**All times are UTC; people see their own time zone.** Timestamps are stored as `TIMESTAMPTZ`, sent as ISO 8601 in UTC, and every comparison and date computation uses UTC. The API's database connections run in UTC whatever the server's own setting, so audit month partitions and hourly charts don't shift. Only the browser converts to the viewer's local time, including times the server names in a message ("until 2026-12-10 15:00 UTC"). Emails and alerts say UTC, because the server doesn't know the reader's zone. One deliberate exception: a policy's business hours are read in the time zone written in that policy.

**Revocation is immediate although facts are cached.** Sessions, people, rules, devices and risk are kept in memory for up to 15 seconds. Triggers in PostgreSQL notify every replica when something relevant changes, and each drops what it knew about that organization. The replica that made the change drops it before it answers, so the next request already sees it; other replicas follow within milliseconds. If a replica loses the notification connection, it forgets everything.

## Devices

- **Enrollment.** The portal issues a code: one use, 10 minutes, bound to the person. The agent creates its key **on the computer** and gets a certificate for 30 days from the organization's own certificate authority. It renews with a fresh key.
- **State.** The agent reports every 5 minutes. What it can't determine counts as missing. The state is evaluated against the current requirements at the moment of each decision.
- **Managed** is never self-declared. An administrator or a signed message from your device management sets it. Serial numbers are matched only if an administrator entered them.
- **Browser and device.** The browser is linked by a link the agent opens on its own machine. It gets its own credential, never the agent's. Optionally the browser must present the device's certificate, which makes a copied cookie useless elsewhere.

## Connectors

A token from the console, valid for an hour and a set number of uses, becomes a credential of its own for each connector, which replaces it by itself about every 5 days. Every 10 seconds the connector reports and receives its list of allowed targets. After 45 seconds of silence it counts as offline. The control plane spreads streams across the healthy connectors of a group.

Metadata and link-local addresses are refused in two places: when the app is saved, and again by the connector, which checks the address it really connects to.

## AI agents

Agents are a separate kind of identity. Rules for people never match agents, and the other way round.

- **Tokens** come from `/oauth2/token` with client credentials. They are opaque, live for 15 minutes and are checked in the database on every request. So revoking works at once.
- **Bound to a key** (DPoP, RFC 9449), by default for new agents: the token stores the thumbprint of the agent's public key, and every request carries a short signed proof for its method, address and token. Each proof is accepted once, remembered in the database (`dpop_proofs`) for all replicas, and removed before the request goes to the app. A tunnel needs one when it opens.
- **Every request** is decided by itself, by method, path, source address and time. Paths that could be read in two ways are refused first.
- **Acting for a person** means: the agent's rule **and** the person's grant **and** what the person may do right now.
- **Stopping:** one agent, all agents, or automatically after 20 refusals in 5 minutes. Running downloads and tunnels end too.
- **Many at once:** refusals are also counted over all agents of an organization ([swarm](guides/ai-agents.md#5-keep-control)). Agents have their own share of every budget, so people and the kill switch keep working.

## Several organizations

Every table with customer data has a `tenant_id`, and isolation doesn't rely on remembering it in a query:

1. Every query filters by the caller's organization.
2. PostgreSQL enforces it again with **row-level security**. Requests log in as their own database role, never as the owner of the tables, and the scope of a request counts only with a tag made with a key that role can't read: even an SQL injection stays in its organization. A request starts in *system* mode, which only looks up whose credential this is. From then on it sees one organization. Without a mode it sees nothing.
3. Each organization has its own encryption key.

Two tests attack this: a route that is deliberately wrong, and a sweep over every route that has an id in its address, using another organization's real ids.

Sign-in finds the organization by link, by verified email domain, or because there is only one. Anyone can learn that a verified email domain belongs to an organization, and its name; nobody can learn whether a person has an account. [Running several](multiple-organizations.md).

## Audit log

- **Can't be edited.** Triggers refuse updates and deletes, and the application's role can't remove the triggers.
- **Shows tampering.** Each event contains the hash of the one before, per organization. Events that arrive together are written in one transaction.
- **Provable from outside.** Every hour the head of the chain is recorded and sent to your log system. A rewritten history no longer matches it, even if a database administrator did it.
- **Complete.** Delivery to log systems is in order and at least once. If the receiver is down, it continues where it stopped.
- **Stays manageable.** One partition per month. Old months can be archived and still be verified.

## Alerts, updates and diagnostics

- **Alerts** read the audit log from a bookmark. An outage of the mail server delays them but loses none. What happens close together is sent as one message. Emergencies never wait.
- **Update check.** Every release publishes a signed list of versions and known vulnerabilities. DNB accepts only a newer list signed with the maintainer's key, imported by hand or fetched if the operator allows it.
- **Diagnostics** look at the installation without the API, so they also work when it doesn't start. Secrets and personal data are removed before anything is written.

## Encryption

```mermaid
flowchart LR
  K["Master key<br/>environment or Vault"] -->|wraps| D1["Data key, organization A"]
  K -->|wraps| D2["Data key, organization B"]
  D1 -->|AES-256-GCM| S1["A's secrets"]
  D2 -->|AES-256-GCM| S2["B's secrets"]
```

Encrypted are secrets that DNB must be able to read again: authenticator seeds, provider and mail passwords, webhook addresses, signing secrets and the key of the device certificate authority. What only needs to be *compared*, such as passwords and tokens, is hashed instead.

A value is bound to its field and its organization, so it can't be copied elsewhere and opened. Changing the master key re-wraps the data keys only. Destroying an organization's data keys makes its secrets unreadable for good.

---

## Data

PostgreSQL holds everything. The schema (`apps/api/src/db/migrations/001_schema.sql`) is applied when the API starts, one replica at a time.

| Area | Main tables |
|---|---|
| Organizations | `tenants`, `tenant_domains` |
| People | `users`, `groups`, `group_memberships`, `role_assignments`, `identity_providers`, `webauthn_credentials`, `user_sessions`, `sign_in_browsers` |
| Devices | `devices`, `device_posture_checks`, `device_enrollments`, `tenant_device_cas`, `signal_integrations` |
| Access | `applications`, `connector_groups`, `connectors`, `policies`, `policy_bindings`, `access_sessions` |
| AI agents | `agents`, `agent_credentials`, `agent_tokens`, `agent_delegations`, `dpop_proofs` |
| Records | `audit_events` (by month), `audit_checkpoints`, `audit_sinks`, `risk_signals`, `alert_channels` |
| Installation | `data_keys`, `replicas`, `connector_presence`, `job_leases`, `rate_counters`, `backup_runs`, `instance_state` |

Ids are random and carry their type, such as `usr_…` or `app_…`.

Cleaned up hourly: device history after 90 days, agent tokens a week after they expire, unused enrollment codes after 30 days, remembered browsers after 180 days without a sign-in.

## Several replicas

A person's request may reach one replica while the connector is attached to another. Replicas record in the database who holds which connector, and forward the work directly to each other. A load balancer may send a connector's answer to another replica than the one that asked; that one passes it on. These calls are signed with a key derived from the system's data key and expire after a minute.

Background jobs take a lease in the database, so each runs once. Budgets for sessions, agents and organizations are counted across all replicas, with about a second of delay. So is the limit per internet address for people who are signed in to the console; for everybody else it counts per replica.

## Performance

Measured with everything on **one** virtual machine with 2 processors: API, connector, database and the load generator.

| | |
|---|---|
| Small pages through the proxy | about 1,700 per second (50 people at once) |
| Downloads | about 95 MB/s |
| TCP streams | about 107 MB/s |
| The portal's app list, with a decision for every app | about 790 per second |

**For 1,000 people:** one server with 2 processors and 4 GB can do it ([Install](install.md)). To survive the loss of a server: 2 or 3 replicas with 2 processors and 4 GB each, a highly available PostgreSQL with 2 to 4 processors, and 2 connectors per network. The API is limited by processor time, so add replicas to grow. [Measurements and method](perf/baseline.md).

## When something fails

DNB refuses when it can't check.

| What fails | What happens |
|---|---|
| One replica | Others take over. Connectors and tunnels reconnect |
| All replicas, or the proxy | Nobody reaches apps through DNB |
| Database | Open apps stop within about 15 seconds, tunnels after about 90 |
| All connectors of a network | Only its apps stop |
| Identity provider | Nobody new signs in. Open sessions continue. Emergency accounts work |
| Endpoint protection or device management | Apps that depend on it refuse. Emergency mode helps |
| Mail server, log system | Delivery waits and continues later |

What to do: [Outage runbook](outage.md#outage-runbook).

---

## Decisions we made

| Decision | Why | What it costs |
|---|---|---|
| Self-hosted first | Traffic and data stay with the customer | Every customer runs and upgrades it |
| One service, one database | Easy to install, back up and understand | The API scales only as a whole |
| Own policy engine instead of a general one | It can explain the nearest rule and what to do, and the console describes rules with the same code | Policies aren't written in a standard language. They are plain JSON and could be exported |
| Opaque tokens instead of JWTs | Revoking works with the next request | Every request needs a lookup, hence the cache |
| An origin per web app | Apps can't attack the console or each other | Wildcard DNS and certificates |
| Connectors relay bytes only | They see no plain text and need no updates for new HTTP features | The broker does all the work |
| PostgreSQL also for notifications, leases and counters | Nothing else to run | A very busy installation may need something else one day |
| PGlite for development | Real PostgreSQL in the process: tests need no server | The tests also run against a real server, because of the differences |

## What is missing

- The agent and client aren't signed with a company certificate, and keys aren't kept in the computer's security chip.
- WebSockets to published web apps for AI agents: their rules name methods, paths and tools, which can't be checked inside one.
- No ready-made connections to Intune, Jamf, CrowdStrike and others. There is a signed webhook.
- Browser isolation is a restricted mode, not a remote browser.
- Tokens of AI agents without a key of their own (switched off for agents that can't sign) can be used by whoever steals them, until they expire or are revoked.
- Cloud key services other than Vault aren't supported yet.

Risks we accept for now: [Threat model](threat-model.md#6-residual-risks-and-planned-work).
