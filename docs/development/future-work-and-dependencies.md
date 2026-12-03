# Future work and external dependencies

What it takes for a customer to run the platform, sized for about **1,000 employees**, and what remains to be built or bought. First written 2026-11-24, after the 7-step enterprise readiness plan was completed; reworked 2026-11-27 for the self-hosted deployment model.

**Deployment model:** DNB is **self-hosted** by each customer, in their own cloud account or data center ([install.md](../install.md)). We provide the software, releases, security fixes, documentation and support. Running it ourselves (managed instances, later a shared SaaS) is a later stage: see [§6](#6-hosting-stages).

Legend: ✅ supported today · ⚠️ partially supported, needs work · ❌ not built

---

## 1. What the customer runs

| Need | Examples | Notes |
|---|---|---|
| Hosting | **Single server** (VM with Docker) for small and mid-size organizations, or **Kubernetes** (EKS/AKS/GKE/on-prem) for high availability | Both are documented step by step in [install.md](../install.md). For 1,000 users on Kubernetes: **2–3 API replicas** (2 vCPU / 4 GB each) for availability. Capacity is not the constraint: one 2-vCPU box sustained ~1,400 req/s (`docs/perf/baseline.md`). |
| PostgreSQL | Bundled with the single-server install; managed with HA for Kubernetes (RDS/Aurora Multi-AZ, Azure Flexible Server, Cloud SQL) | Enable point-in-time recovery. About 2–4 vCPU / 8–16 GB at 1,000 users. The app user must not be a superuser; it needs `CREATEROLE` once (row-level security role), see install.md. |
| Key management | Local key (`DNB_ENCRYPTION_KEY`, stored in their secret manager) or ✅ HashiCorp Vault Transit | ⚠️ AWS KMS and GCP KMS adapters are **not built** (the `KeyProvider` interface is ready). |
| DNS and TLS | Their DNS; Let's Encrypt (automatic on the single server) or cert-manager / ACM | A console hostname plus a **wildcard** for apps (`*.apps.example.com`). A separate registrable domain for apps is even better. |
| Ingress / load balancer (Kubernetes) | ingress-nginx, AWS ALB | Must support long-lived WebSockets, overwrite `X-Forwarded-For`, pass `Proxy-Authorization` (AI agents), and forward the client certificate when device mTLS is enabled. The single server uses the bundled Caddy. |
| Monitoring | Their Prometheus/Grafana or Datadog; their paging | `/metrics`, alert rules and runbooks are provided ([operations.md](../operations.md)). |
| Backups | Database backups / PITR; WORM storage (e.g. S3 Object Lock) for audit archives | Never store the encryption key with the backups. Run `npm run dr-drill` quarterly. |
| Email | Their SMTP server or provider (SES, SendGrid, Microsoft 365 with SMTP sign-in) | ✅ Invitations and security alerts (Settings → Email). Optional. |

## 2. What the customer integrates

| Category | Typical vendors | Status |
|---|---|---|
| Identity provider (SSO) | Okta, Microsoft Entra ID, Google Workspace, Ping | ✅ OIDC and SAML sign-in. |
| User provisioning | Okta / Entra SCIM | ✅ SCIM 2.0. Tested against our own suite only: validate with Okta's SCIM validator and a real Entra tenant during the first deployments. |
| Device management (MDM) | Microsoft Intune, Jamf, Kandji | ⚠️ The platform accepts **signed webhooks**, but these vendors don't send that format. **Adapters are needed** (poll the Intune Graph API or Jamf API → signed webhook). See §8 (needs vendor sandboxes). |
| Endpoint protection (EDR) | CrowdStrike Falcon, Defender for Endpoint, SentinelOne | ⚠️ Same: **an adapter is needed** for alerts and risk. The device agent already detects whether they are *running*. See §8. |
| SIEM | Splunk, Microsoft Sentinel, Datadog, Elastic | ✅ Audit streaming (JSON, NDJSON, Splunk HEC). |
| Private app networks | Their data centers or VPCs | ✅ **Connectors**: 2 per site or VPC for redundancy, small VMs or containers, outbound HTTPS only. |
| Device agent rollout | Through their MDM | ⚠️ The agent runs on Node and is unsigned: see §3. |

## 3. What we provide as the vendor

| Item | Status |
|---|---|
| Versioned releases: multi-arch images with provenance and SBOM, Helm charts, single-server and connector stacks | ✅ (GHCR, `release.yml`). The packages still have to be made public. |
| Installation, operations and onboarding documentation | ✅ ([install.md](../install.md), [configuration.md](../configuration.md), [operations.md](../operations.md), [guides](../README.md)) |
| Security fixes and advisories, supported-versions policy, release notes | ⚠️ Fixes ship as releases; advisories and changelog are a process to set up (§8); the signed release file carries notes, advisories and the oldest supported version, and installations warn from it. |
| Support tooling: diagnostics bundle, upgrade check, offline installs | ⚠️ Diagnostics bundle ✅, upgrade check ✅ (signed release file); *Offline installs* is planned in TASKS.md. |
| Signed native device agent | ❌ See §4. |
| Independent security evidence | ❌ External penetration test (needed now); SOC 2 / ISO 27001 for our own operations only once we host (§6). |

## 4. Gaps to close before a real customer

1. **MDM and EDR adapters (Intune, Jamf, CrowdStrike).** The biggest practical gap: without them, "managed" and "compliant" have to be set by an admin by hand. Buildable now, given sandbox or trial tenants for each vendor.
2. **Email and notifications.** Done: invitations and alerts through the customer's own SMTP server, and alerts in Slack and Teams. Still to do: OAuth sign-in for mail accounts that no longer allow SMTP passwords, if a customer needs it.
3. **Signed native device agent.** Rolling out to 1,000 laptops through an MDM realistically needs signed builds: an Apple Developer ID with notarization (macOS), a code-signing certificate (Windows). Production keys should live in the TPM / Secure Enclave.
4. **Procurement evidence.** An external penetration test report and a security whitepaper (how the software protects data, what it stores, where). Self-hosted, customers assess the *software*; SOC 2 / ISO 27001 cover a vendor's own operations, so they become necessary only when we host (§6).
5. **Cloud KMS adapters.** AWS KMS (planned in TASKS.md, tested with LocalStack, then a real account) and GCP KMS (§8) `KeyProvider` implementations.
6. **Scale validation.** A load test on real multi-node infrastructure (all measurements so far come from one 2-vCPU VM).
7. **Support process.** A support channel, response targets and an escalation path for customers' admins.

### Mobile devices (future)
iOS and Android: device posture and trust for phones and tablets. We can't easily ship our own agent there, so posture would most likely come from the customer's MDM (Intune, Jamf, Workspace ONE) through the MDM adapters. Passkeys and the portal already work in mobile browsers. Needs real devices and MDM tenants to build and test.

## 5. Example customer stack

**Small or mid-size (single server):** one VM (2 vCPU / 4 GB) with the single-server stack (Caddy, API, PostgreSQL) · their DNS · 2 connector containers per site · Okta or Entra ID for SSO · Microsoft Defender (built in) on laptops · nightly database dumps off the server.

**Larger (AWS, high availability):** EKS (3 API pods) · RDS PostgreSQL Multi-AZ with PITR · ingress-nginx or ALB · Route 53 + cert-manager or ACM wildcard certificate · Vault (or the key in Secrets Manager) · S3 Object Lock for audit archives · their Prometheus/Grafana and paging · their SMTP relay · Okta (SSO + SCIM) · Intune or Jamf · CrowdStrike · Splunk · 2 connector VMs per site.

## 6. Hosting stages

| Stage | Who operates DNB | Needed before we start it |
|---|---|---|
| **1. Self-hosted** (now) | The customer | Releases, documentation, support process, external pentest |
| **2. Kept ready** | — | Nothing: multi-tenancy and the operator API stay in the product |
| **3. Managed dedicated instances** (on demand) | Us, one separate install per customer, in our cloud or in the customer's cloud account | An on-call rotation, monitoring and backups for the instances we run, a contract covering operations (SLA, data processing) |
| **4. Shared multi-tenant SaaS** (later) | Us, one deployment for many customers | An operations team (24/7), SOC 2 Type II, regional data-plane brokers / points of presence (DNB is in the data path: hosting carries every customer's app traffic and its bandwidth), status page, billing and metering, and enough demand |

What would bring stage 3 forward: first customers that are small companies without IT staff. What keeps us at stage 1: regulated or mid-size customers with their own IT, who usually prefer to keep data and traffic in their own network.

## 7. Who can do what

| Item | Can be built in-repo now | Needs an outside party |
|---|---|---|
| Intune / Jamf / CrowdStrike adapters | ✅ (needs sandbox credentials) | Vendor sandbox tenants |
| Email / Slack / Teams notifications | ✅ (`make demo-notifications`) | A mailbox with SMTP, a Slack workspace and a Teams channel to check it for real |
| AWS / GCP KMS providers | ✅ (code; AWS testable here with LocalStack) | Cloud accounts for a final check; GCP has no emulator |
| Signed native agent builds | Partially (build pipeline) | Apple / Windows signing certificates, real devices |
| Penetration test | Preparation only | Pentest firm |
| SOC 2 / ISO 27001 | Preparation only, and only once we host (stages 3–4) | Auditor |
| Multi-node load test, regional brokers | IaC and scripts | Cloud budget |

## 8. Planned work that needs more infrastructure

Moved here from TASKS.md on 2026-11-28. TASKS.md keeps only work that can be built **and demonstrated** on the infrastructure we have today (one Linux machine with Docker since 2026-11-28; no vendor or cloud accounts, no macOS or Windows). Each item below names what it is waiting for; it moves back to TASKS.md once that exists.

### Needs vendor, identity-provider or cloud accounts
| Item | What it is | Waiting for |
|---|---|---|
| **EDR/MDM adapters** (CrowdStrike Falcon first, then Defender for Endpoint, SentinelOne, Intune, Jamf) | Vendor verdicts and alerts → device posture and risk within seconds. Customers with an EDR keep it; DNB adds the access response. Customers without one rely on their OS's built-in protection, which DNB requires (TASKS.md, posture). No Falcon clone: no kernel sensor, no blocking. | Vendor sandbox tenants |
| **Device trust for SaaS apps** (Salesforce, Slack, Microsoft 365) | DNB between the customer's identity provider and their SaaS apps (SAML/OIDC), so device and risk policies apply to SaaS sign-ins too | SaaS developer tenants and a real IdP |
| **Shared Signals (CAEP / RISC)** | Receive and send standard security signals ("session revoked", "account compromised") with Okta, Entra, Google | IdP tenants that transmit signals |
| **Cloud workload identities** (AWS, Azure, GCP) and GitLab OIDC | The Kubernetes service-account and GitHub Actions parts moved back to TASKS.md (Docker) | Cloud and GitLab accounts |
| **GCP KMS provider** (AWS moved back to TASKS.md, tested with LocalStack) | `KeyProvider` implementation | A GCP project (no local emulator) |
| **Marketplace images and Artifact Hub listing** (the one-line installer moved back to TASKS.md) | VM images in the AWS, Azure and Google Cloud marketplaces | Marketplace accounts; a public repository |

### Needs other operating systems, hardware or browser support
| Item | Waiting for |
|---|---|
| **macOS and Windows posture collectors** (Defender, XProtect/Gatekeeper/SIP, screen lock) | Real Macs and Windows machines (CI runners only for smoke tests) |
| **Signed native agent, hardware-backed device keys** (TPM / Secure Enclave) | Signing certificates, real devices (see §4) |
| **osquery integration** | Docker available here: ready when prioritised (lower value for now) |
| **Browser-only device checks** (extension for unmanaged devices) | A desktop browser to build and test extensions |
| **Device Bound Session Credentials** (browser sessions bound to a device key) | Broad browser support |
| **Network mode for legacy apps** (WireGuard-style access to a network segment) | Docker with WireGuard available here: ready when prioritised; large and pulls toward a VPN, so only on customer demand |
| **Browser-based RDP** (SSH and database consoles moved back to TASKS.md) | An `xrdp` container works for a demo; Windows RDP hosts for real validation |
| **Quantum-safe encryption** (hybrid post-quantum key exchange for TLS and tunnels) | Default support in Node and browsers |
| **Mobile devices** | See §4 |

### Buildable here, but lower value for now
Kept out of the near-term list so it stays focused; revisit when a customer asks.
- **mTLS-bound agent tokens (RFC 8705)**: DPoP covers the same threat with simpler deployment.
- **Data-loss controls in the proxy**: download limits by type or size, watermarking, no copy/paste or printing in restricted mode.
- **Sign-in for legacy apps with their own login form** (DNB fills in a stored credential).
- **Finding internal apps** (connectors suggest reachable services as apps).
- **Automatic access from HR attributes** (birthright rules; immediate session end on deprovisioning).
- **Configuration as code** (Terraform provider, "policies in git" with dry-run in CI).
- **Self-service privacy tools** (retention UI, full export, delete an organization); self-hosted customers already own the database.
- **Legal hold for audit data.**
- **Identity-header verification libraries** (Node, Python, Go, Java, .NET; one example verifier exists).
- **Translations and accessibility statement** (WCAG 2.2).
- **License keys** (only if DNB is licensed per user or organization).
- **Release notes and security advisories** as a process (see §3).
