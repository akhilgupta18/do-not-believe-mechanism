# Operations

## Health endpoints

| Endpoint | Use |
|---|---|
| `GET /healthz` | Liveness: the process is up. |
| `GET /readyz` | Readiness: the database is reachable and migrations are applied. Returns 503 otherwise. |
| `GET /metrics` | Prometheus exposition. Set `DNB_METRICS_TOKEN` and configure Prometheus with `authorization: { credentials: … }`; without a token only private source IPs are answered. Also blocked at the ingress (the Helm chart does). |

## Logs
Structured JSON (pino) on stdout, one line per event. Every line has `time`, `level`, `reqId`, and `trace_id` when inside a request. Cookies, `Authorization` and CSRF headers are redacted; audit payload keys that look like secrets are masked.

```json
{"level":"info","time":"2026-11-24T10:00:00.000Z","reqId":"6f1…","trace_id":"4bf9…","req":{"method":"POST","url":"/api/portal/apps/app_gitlab/access"},"msg":"incoming request"}
```

Correlate across systems with:
- `x-request-id`: accepted from the client if well-formed, always returned, stored in audit events
- `traceparent`: W3C, propagated and returned

## Tracing
The service propagates W3C trace context and logs `trace_id`. To export spans to an OTLP collector, install the OpenTelemetry auto-instrumentation and preload it:

```bash
npm i @opentelemetry/auto-instrumentations-node
OTEL_SERVICE_NAME=dnb-api OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318 \
  node --import @opentelemetry/auto-instrumentations-node/register --import tsx apps/api/src/server.ts
```

This auto-instruments HTTP, Fastify and pg.

## Metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `dnb_access_requests_total` | counter | outcome, sensitivity | Every enforced access decision |
| `dnb_access_denies_total` | counter | code | Denials and challenges by reason code |
| `dnb_policy_evaluation_duration_seconds` | histogram | | PDP latency (typically < 1 ms) |
| `dnb_access_sessions_active` | gauge | | Live application sessions |
| `dnb_connectors` | gauge | status | Connectors by `pending/healthy/degraded/offline` |
| `dnb_tunnel_requests_total` | counter | result | Proxied requests: `ok/upstream_error/timeout/error` |
| `dnb_auth_logins_total` / `dnb_auth_failed_logins_total` | counter | method / reason | Sign-ins |
| `dnb_device_posture_failures_total` | counter | check | Failed posture checks |
| `dnb_http_request_duration_seconds` | histogram | method, route, status | API latency |
| `dnb_http_errors_total` | counter | route | 5xx responses |
| `dnb_audit_events_total` | counter | action, result | Audit throughput |
| `dnb_audit_sink_deliveries_total` | counter | result | Audit batches delivered to SIEM destinations |

### Suggested dashboard (Grafana)
- **Row "Access":**
  - decisions per minute by outcome: `sum by (outcome) (rate(dnb_access_requests_total[5m]))`
  - deny rate
  - top deny codes: `topk(5, sum by (code) (increase(dnb_access_denies_total[1h])))`
  - active sessions
- **Row "Connectors":**
  - `dnb_connectors` by status
  - tunnel results: `sum by (result) (rate(dnb_tunnel_requests_total[5m]))`
- **Row "Identity":** logins vs failed logins; failed-login reasons
- **Row "Devices":** posture failures by check
- **Row "API":**
  - p50/p95/p99 latency: `histogram_quantile(0.95, sum by (le) (rate(dnb_http_request_duration_seconds_bucket[5m])))`
  - 5xx rate
  - PDP p99

### Alerts
Ready-to-load rules live in [`infra/observability/prometheus-alerts.yaml`](../infra/observability/prometheus-alerts.yaml):
- no healthy connectors (critical)
- connector offline
- deny spike (> 50% of requests)
- failed-login burst
- PDP p99 > 10 ms
- API 5xx > 2%
- API p95 > 500 ms
- posture failures rising

## Runbooks

### Connector offline
1. Console → Connectors: check "last heartbeat" and the connector version.
2. On the connector host, run `docker logs dnb-connector` (or `kubectl logs`). Look for `control plane unreachable` (egress/DNS/TLS) or `credential rejected` (the connector then exits with status 3, so the container shows as failing) (revoked; re-enroll with a new token).
3. Check outbound 443 from the host: `curl -sS https://access.example.com/healthz`.
4. Run 2 or more connectors per group so a single failure does not cause an outage.

### Deny spike
1. Overview → "Top denial reasons".
2. `DEVICE_POSTURE_FAILED` spike → check the EDR/MDM rollout (e.g. EDR agent update).
3. `NOT_ENTITLED` spike → recent policy change? Audit log, filter `policy.`, then compare with the impact preview.
4. `CONNECTOR_UNAVAILABLE` → see "Connector offline".

### Suspected account compromise
Users → user → **Revoke sessions** (ends portal and app sessions immediately) → raise a `critical` risk signal (blocks all apps through the risk guardrails) → reset credentials at the IdP → review the audit log filtered by actor.

### Audit stream failing
`audit.sink_failing` in the audit log, or `dnb_audit_sink_deliveries_total{result="failure"}` rising, means the destination is down or rejecting requests. The Audit page shows the last error and the number of waiting events. Nothing is lost: the cursor only advances on 2xx, so fix the receiver, then click **Deliver now**.

### Audit integrity alarm
Audit log → **Verify integrity**. If `ok=false`, the response names the first broken event. Preserve the database snapshot, compare it with the exported NDJSON or SIEM copy, and treat it as a security incident.

## Break-glass access
Sealed emergency admin accounts for when single sign-on is down (identity provider outage, broken SSO configuration, expired IdP certificate). They work even when password sign-in is turned off.

- **Set up (do it now, not during an outage):** Settings → Emergency access → **New emergency account**, as a super admin who signed in with MFA in the last 30 minutes. Up to two accounts. The organization, account ID (`bg-…`), a generated password and an authenticator secret (QR code) are shown **once**. Print or write them down, add the authenticator to a dedicated phone or hardware token kept with the envelope (or keep the secret with the password), seal the envelope, and store the two accounts in different places (e.g. the office safe and a director's home safe).
- **Use:** on the sign-in page, **Emergency sign-in** (`/login/emergency`). The session is a full super-admin session for 60 minutes; sign in again if the outage lasts longer.
- **What happens on every use:** a critical audit event `auth.break_glass` (also streamed to your SIEM), a critical risk signal, the `dnb_break_glass_sign_ins_total` metric and the `DNBBreakGlassUsed` alert, and a red banner on every admin's console with **End it now**. Failed attempts are audited too, and five in a row lock the account for 15 minutes and raise a high risk signal (`DNBBreakGlassAttempts` fires after three).
- **Limits:** emergency accounts never sign in through the normal page, passkeys or SSO, and are not listed under Users or visible to SCIM. An emergency session cannot create, reseal or delete emergency accounts, or change its own authenticator or passkeys.
- **After an emergency:** sign in normally and **Reseal** the account (new credentials; the opened envelope stops working). Until then, admins see "needs new credentials". Review the audit log for what the emergency session did.
- **Test every 90 days:** sign in with each account, check the alert reached you, then reseal it.

## Backup and restore
State lives entirely in PostgreSQL, plus secrets in your secret manager.

### Built-in backups (`dnb-backup`)
The single-server stack runs a `backup` service (Helm: `backup.enabled`, a CronJob). Every day at `BACKUP_SCHEDULE_UTC` (and at start-up when the last good backup is over 24 hours old) it takes a `pg_dump -Fc`, checks that the archive is readable, encrypts it with [age](https://age-encryption.org) and writes it to the `backups` volume and, if configured, an S3-compatible bucket. It keeps the newest backup of each of the last 7 days plus one per week for 4 weeks (`BACKUP_KEEP_DAILY`, `BACKUP_KEEP_WEEKLY`).

- **Encryption:** backups are encrypted to an age **public** key. The server can write backups but cannot read them, so a stolen server or bucket does not expose the database. The **private** key is needed only to restore: keep it offline (password manager, safe), never on the server. Losing it makes every backup unreadable.
- **Set up:** `docker compose run --rm backup keygen` prints a key pair (generated in memory; nothing is written to the server). Put the public key in `.env` as `BACKUP_AGE_RECIPIENTS` (several keys, comma separated, let more than one person restore), store the private key, then `docker compose up -d`. Check with `docker compose run --rm backup check`, and take a first backup with `docker compose run --rm backup backup`.
- **Off-site:** set `BACKUP_S3_BUCKET` (plus `BACKUP_S3_ENDPOINT` for anything but AWS) and an access key that can only write and delete in that bucket. Without a bucket, the backups are on the same disk as the database: copy the `backups` volume elsewhere.
- **Monitoring:** each run is recorded. The console overview warns super admins when no backup has succeeded in `BACKUP_MAX_AGE_HOURS` (default 26) or the last one failed. `/metrics` exports `dnb_backup_last_success_timestamp_seconds` and `dnb_backup_last_run_ok`, and the alerts `DNBBackupMissing` and `DNBBackupFailed` are in `infra/observability/prometheus-alerts.yaml`. When a backup fails, `docker compose logs backup` says why.
- **List:** `docker compose run --rm backup list`.
- **What is not in the backup:** `DNB_ENCRYPTION_KEY` (keep a copy, separately) and, on the single server, the `caddy_data` volume (certificates are re-issued automatically if lost).

**Restore (single server):**
1. `docker compose stop api`. The restore refuses while the API is connected.
2. `docker compose run --rm -T backup restore latest --yes < private-key.txt` (the key is piped in, never copied onto the server). You can name a backup from `list` instead of `latest`. If the server was rebuilt, `latest` also finds backups that exist only in the bucket. The restore decrypts the backup, checks it, then replaces the `dnb` database. Roles are recreated if the PostgreSQL server is new.
3. `docker compose start api` with the same `DNB_ENCRYPTION_KEY`. Migrations newer than the backup apply automatically.
4. Sign in, then **Audit log → Verify integrity**.

`make backup-drill` (and CI, on every change) runs the whole thing: back up to a bucket, destroy the database and the local copy, restore onto a new PostgreSQL, sign in with the old password.

### Other setups
- **Backups:** managed Postgres with PITR (7–35 days) is the primary recovery path on Kubernetes or in the cloud; `dnb-backup` adds portable, provider-independent copies. Otherwise `pg_dump -Fc` daily, encrypted, stored off-site. Also stream the audit log to a SIEM: **Audit log → Stream to your SIEM** (JSON, NDJSON or Splunk HEC; HMAC-signed with `X-DNB-Signature = v1=HMAC_SHA256(secret, "<X-DNB-Timestamp>.<body>")`; ordered and at-least-once, so deduplicate on `id` or `seq`). Hourly `audit.anchor` events let you later run **Verify against an anchor from your SIEM**.
- **Keys:** back up `DNB_ENCRYPTION_KEY` separately from database backups. Without it, IdP client secrets, TOTP seeds and app signing secrets cannot be decrypted. Users would then need to re-enroll MFA and admins would need to re-enter IdP secrets.
- **Restore (manual `pg_dump` files):**
  1. Provision Postgres and run `pg_restore -d "$DATABASE_URL" --clean --if-exists dnb-YYYY-MM-DD.dump`.
  2. Start the API with the same `DNB_ENCRYPTION_KEY`. Migrations newer than the backup apply automatically.
  3. Call `GET /api/audit/verify` and record the result.
  4. Connectors reconnect on their own; sessions issued after the backup are invalid and users simply sign in again.
- **Local dev:** `make reset` wipes `.data/` (the embedded DB, dev key and connector credential).
- **Restore drill:** perform a test restore quarterly into a staging environment and run the smoke checks from deployment.md.

## Security hardening checklist (production)
- [ ] `NODE_ENV=production`; the service refuses demo mode, missing secrets or a non-https `PUBLIC_URL`
- [ ] `DNB_ENCRYPTION_KEY` is 32 random bytes (`openssl rand -base64 32`), from a secret manager, and rotated through a planned re-encryption job
- [ ] Database role without superuser, `TRIGGER` or DDL rights at runtime; run migrations with a separate role
- [ ] TLS terminated at the ingress with HSTS (console host and `*.<apps domain>`); `TRUST_PROXY=true` only behind a proxy that overwrites `X-Forwarded-For`; `DNB_GEO_HEADER` only if the edge overwrites that header
- [ ] `DNB_APPS_DOMAIN` is a dedicated domain (never the console host or its parent)
- [ ] `/metrics` not exposed publicly (`DNB_METRICS_TOKEN` set; without it the API answers only direct private-network scrapes, never requests relayed by the ingress)
- [ ] Devices managed by MDM have their MDM serial bound by an admin; SCIM tokens bound to their IdP
- [ ] OIDC IdP configured, tested and enabled; password sign-in disabled; IdP enforces phishing-resistant MFA for admins
- [ ] At least two super admins, and two sealed emergency accounts (Settings → Emergency access) stored in different places and tested in the last 90 days
- [ ] Sensitivity guardrails enforced (Settings), and every app classified
- [ ] Two or more connectors per group; connector egress restricted by NetworkPolicy or firewall to the control plane plus app CIDRs
- [ ] Upstream apps verify `X-DNB-Signature`, and app signing secrets are rotated after owner changes
- [ ] At least one SIEM destination streaming (Audit log page) with an alert on `audit.sink_failing`; anchors spot-checked with "Verify against an anchor"
- [ ] Alerts from `prometheus-alerts.yaml` routed to on-call
- [ ] `npm audit --omit=dev` (`make audit-deps`) and container image scanning (e.g. `trivy image`) in CI; Dependabot or Renovate enabled
- [ ] Backups and key backups tested by a restore drill
