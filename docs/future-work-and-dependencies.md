# Future work and external dependencies

What it takes to deploy the platform for an enterprise customer, sized for about **1,000 employees**, and what remains to be built or bought. Written 2026-11-24, after the 7-step enterprise readiness plan was completed.

Legend: ✅ supported today · ⚠️ partially supported, needs work · ❌ not built

---

## 1. What you run (the provider)

| Need | Examples | Notes |
|---|---|---|
| Cloud hosting | AWS, Azure or GCP: Kubernetes (EKS/AKS/GKE) or containers | A Helm chart exists (`infra/helm`). For 1,000 users, run **2–3 API replicas** (2 vCPU / 4 GB each) for availability. Capacity is not the constraint: one 2-vCPU box sustained ~1,400 req/s (`docs/perf/baseline.md`). |
| Managed PostgreSQL with HA | AWS RDS/Aurora (Multi-AZ), Azure Flexible Server, Cloud SQL | Enable point-in-time recovery. About 2–4 vCPU / 8–16 GB. The database user must be able to `SET ROLE dnb_app`, which the migrations set up (row-level security). |
| Key management | ✅ HashiCorp Vault Transit | ⚠️ AWS KMS and GCP KMS adapters are **not built** (the `KeyProvider` interface is ready). Until then, use Vault, or keep the master key in AWS Secrets Manager / Azure Key Vault and pass it as `DNB_ENCRYPTION_KEY`. |
| DNS and TLS | Route 53 or Cloudflare; ACM or Let's Encrypt | A console hostname plus a **wildcard** for apps (`*.apps.example.com`). Prefer putting apps on a separate registrable domain from the console. |
| Ingress / load balancer | nginx ingress, AWS ALB, Cloudflare | Must support long-lived WebSockets, overwrite `X-Forwarded-For`, pass `Proxy-Authorization` (used by AI agents), and forward the client certificate when device mTLS is enabled. |
| Monitoring and paging | Prometheus + Grafana or Datadog; PagerDuty or Opsgenie | `/metrics` and alert rules exist. You also need log collection (Loki, CloudWatch, Datadog). |
| Backups | Continuous DB backups / PITR; WORM storage (S3 Object Lock) for audit archives | Never store the master key with backups. Run `npm run dr-drill` quarterly. |
| Email | Amazon SES, SendGrid, Postmark | ❌ The platform sends **no email** today (see §3). |
| Status page and support desk | Statuspage, Better Stack; Zendesk, Freshdesk | Customer-facing operations. |

## 2. What the customer brings (integrations)

| Category | Typical vendors | Status |
|---|---|---|
| Identity provider (SSO) | Okta, Microsoft Entra ID, Google Workspace, Ping | ✅ OIDC and SAML sign-in. |
| User provisioning | Okta / Entra SCIM | ✅ SCIM 2.0. Tested against our own suite only: validate with Okta's SCIM validator and a real Entra tenant during onboarding. |
| Device management (MDM) | Microsoft Intune, Jamf, Kandji | ⚠️ The platform accepts **signed webhooks**, but these vendors don't send that format themselves. **Adapters are needed** (poll the Intune Graph API or Jamf API → signed webhook). |
| Endpoint protection (EDR) | CrowdStrike Falcon, Defender for Endpoint, SentinelOne | ⚠️ Same: **an adapter is needed** (e.g. CrowdStrike Streaming or Event API → signed webhook) for alerts and risk. The device agent already detects whether they are *running*. |
| SIEM | Splunk, Microsoft Sentinel, Datadog, Elastic | ✅ Audit streaming (JSON, NDJSON, Splunk HEC). |
| Private app networks | Customer data centers or VPCs | ✅ **Connectors**: 2 per site or VPC for redundancy, small VMs or containers, outbound HTTPS only. |
| Device agent rollout | Through the customer's MDM | ⚠️ The agent runs on Node and is unsigned: see §3. |

## 3. Gaps to close before a real customer

1. **MDM and EDR adapters (Intune, Jamf, CrowdStrike).** The biggest practical gap: without them, "managed" and "compliant" have to be set by an admin by hand. Buildable now, given sandbox or trial tenants for each vendor.
2. **Email and notifications.** Invites, device-agent enrollment commands and security alerts are shown in the console, not emailed. With SSO plus SCIM most users never need an invite, but admins need alert and lockout emails, and optionally Slack or Teams.
3. **Signed native device agent.** Rolling out to 1,000 laptops through an MDM realistically needs signed builds: an Apple Developer ID with notarization (macOS), a code-signing certificate (Windows). Production keys should live in the TPM / Secure Enclave.
4. **Procurement evidence.** An external penetration test report, then SOC 2 Type II (or ISO 27001), a DPA and data-residency answers. Enterprise security teams ask for these before signing.
5. **Cloud KMS adapters.** AWS KMS and GCP KMS `KeyProvider` implementations, to be tested against real accounts.
6. **Scale validation.** A load test on real multi-node infrastructure (all measurements so far come from one 2-vCPU VM), plus regional data-plane brokers / PoPs for global customers.
7. **Support operations.** Status page, support desk, on-call rotation, SLOs.

## 4. Example minimal stack (AWS)

**Provider:** EKS (3 API pods) · RDS PostgreSQL Multi-AZ with PITR · ALB or nginx ingress · Route 53 + ACM wildcard certificate · Vault (or the master key in Secrets Manager) · S3 Object Lock for audit archives · Prometheus/Grafana + PagerDuty · SES for email.

**Customer:** Okta (SSO + SCIM) · Intune or Jamf · CrowdStrike · Splunk · 2 connector VMs per site.

## 5. Who can do what

| Item | Can be built in-repo now | Needs an outside party |
|---|---|---|
| Intune / Jamf / CrowdStrike adapters | ✅ (needs sandbox credentials) | Vendor sandbox tenants |
| Email / Slack notifications | ✅ | Email provider account |
| AWS / GCP KMS providers | ✅ (code) | Cloud accounts to test |
| Signed native agent builds | Partially (build pipeline) | Apple / Windows signing certificates, real devices |
| Penetration test, SOC 2 / ISO 27001 | Preparation only | Pentest firm, auditor |
| Multi-node load test, regional PoPs | IaC and scripts | Cloud budget |
