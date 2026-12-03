# Deployment

> New installation? Start with the step-by-step **[installation guide](install.md)** (single server or Kubernetes). This page is the reference: every setting, plus runbooks.

## Topology

```
Internet ──TLS──▶ Ingress / LB ──▶ dnb-api (control plane + broker + console)  ──▶ PostgreSQL 16
                                          ▲
                     outbound 443 only    │
Private network:  dnb-connector ×2 ────────┘ ──▶ private apps
```

## Configuration

| Variable | Required (prod) | Default | Notes |
|---|---|---|---|
| `NODE_ENV` | ✓ | development | `production` enables all safety checks |
| `DATABASE_URL` | ✓ | (embedded PGlite) | `postgres://user:pass@host:5432/db?sslmode=require` |
| `DNB_ENCRYPTION_KEY` | ✓ | dev: generated into `.data/dev-encryption.key` | 32 bytes, base64 |
| `PUBLIC_URL` | ✓ | `http://localhost:8080` | Must be `https://` in production; used for the OIDC redirect URI and connector commands |
| `WEB_ORIGIN` |  | prod: `PUBLIC_URL`'s origin · dev: `http://localhost:5173` | Allowed browser origin (invite links, passkey RP ID, CORS). Set it only when the console is served from another origin than the API |
| `DNB_WEB_DIST` |  |  | Directory of the built console to serve from the API (single-origin deployment) |
| `DNB_APPS_DOMAIN` | ✓ | dev: `apps.localhost` | Every web app is served at `https://<alias>.<DNB_APPS_DOMAIN>` (its own origin, isolated from the console). Needs wildcard DNS and a wildcard certificate. Must not contain the console host. |
| `TRUST_PROXY` |  | false | Client IP from `X-Forwarded-For`: `true` = trust exactly **one** hop (the ingress); a number = that many hops; otherwise a CIDR/IP list of trusted proxies. Never set it higher than your real proxy chain, or clients can spoof their IP |
| `DNB_METRICS_TOKEN` |  | — | Bearer token required on `/metrics`. Without it, `/metrics` answers only loopback/RFC 1918/CGNAT/ULA source IPs |
| `DNB_MAX_UPLOAD_MB` |  | 1024 | Largest request body proxied to an app (streamed; bodies are never held in memory). The ingress must not limit bodies below this: the chart sets nginx's `proxy-body-size: "0"` and turns buffering off |
| `DATABASE_POOL_MAX` |  | 10 | PostgreSQL connections per replica (replicas × this must stay below the server's `max_connections`) |
| `DNB_UPSTREAM_IDLE_SECONDS` |  | 120 | An app that sends nothing for this long is timed out (504) |
| `DNB_KMS_PROVIDER` |  | local | `local` (KEK = `DNB_ENCRYPTION_KEY`) or `vault-transit` (`DNB_VAULT_ADDR`, `DNB_VAULT_TOKEN`, `DNB_VAULT_TRANSIT_KEY`, optional `DNB_VAULT_TRANSIT_MOUNT`, `DNB_VAULT_NAMESPACE`) |
| `DNB_ENCRYPTION_KEYS_PREVIOUS` |  | — | Comma-separated old KEKs (base64) kept during a local KEK rotation |
| `DNB_AGENT_RATE_PER_MINUTE` |  | 600 | Default per-agent budget when its policy sets none |
| `DNB_AGENT_DENY_THRESHOLD` |  | 20 | Behavioural policy denials in 5 minutes after which an agent is suspended automatically |
| `DNB_RATE_LIMIT_PER_MINUTE` |  | 6000 | Per source IP (generous: offices share NAT addresses; sensitive routes have their own limits) |
| `DNB_SESSION_RATE_PER_MINUTE` |  | 1200 | Per console session, cluster-wide |
| `DNB_SIGNIN_IP_PER_MINUTE` |  | 300 | Sign-in endpoints (login, passkey, discovery, tunnel code exchange) per source IP: office-sized, since a whole office or VPN signs in through one address |
| `DNB_SIGNIN_ACCOUNT_PER_MINUTE` |  | 10 | Password attempts per (source IP, account), cluster-wide; account lockout applies on top |
| `DNB_SIGNIN_DISCOVERY_MISSES_PER_MINUTE` |  | 30 | Sign-in discovery lookups that find no organization, per source IP (anti-enumeration) |
| `DNB_IMPACT_MAX_EVALUATIONS` |  | 20000 | Upper bound of user × app pairs one policy impact analysis evaluates (larger tenants get a result marked partial) |
| `DNB_AUDIT_EXPORT_BATCH` |  | 5000 | Rows per database batch while streaming an audit export (the export is always complete) |
| `DNB_WEB_SOURCEMAP` |  | false | Build the console with source maps (not shipped by default) |
| `DNB_CONNECTOR_IMAGE` |  | `ghcr.io/akhilgupta18/dnb-connector:0.1.3` | Connector image shown in the console's deploy commands (set it when you mirror images to your own registry) |
| `DNB_ALLOW_INSECURE_CONTROL_PLANE` |  | false | Connector only: allow `http://` to a non-local control plane (the docker compose demo network); never in production |
| `DNB_APP_SESSION_RATE_PER_MINUTE` |  | 6000 | Per app session (proxied traffic), cluster-wide |
| `DNB_AUTH_CACHE_SECONDS` |  | 15 | Authorization cache TTL (changes still invalidate instantly via LISTEN/NOTIFY); 0 disables |
| `DNB_GEO_HEADER` |  | (unset) | Name of a client-country header (e.g. `cf-ipcountry`). Only set it if your edge **sets and overwrites** that header on every request; otherwise clients can spoof their location. |
| `DNB_CLIENT_CERT_HEADER` |  | (unset) | Header in which your ingress forwards the verified device client certificate (URL-encoded PEM, e.g. `ssl-client-cert`). Set it only if the ingress overwrites that header. It turns on mTLS binding for device agents. |
| `DNB_INTERNAL_URL` | multi-replica | (unset) | How other replicas reach this one, e.g. `http://$(POD_IP):8080`. Setting it enables multi-replica mode. Never expose `/internal/` publicly. |
| `DNB_SMTP_ALLOWED_HOSTS` |  | — | Mail relays on internal addresses that organizations may enter under Settings → Email, comma-separated: `host` (ports 25, 465, 587, 2525) or `host:port`. Only these may be used without encryption. Public mail servers need no entry |
| `DNB_UPDATE_URL` |  | — | https address of the signed release file (`dnb-releases.json`), fetched twice a day to warn about vulnerable versions. Unset: nothing is contacted, import the file in the console |
| `DNB_AUDIT_ANCHOR_MINUTES` |  | 60 | Hash-chain anchor interval |
| `DNB_REVERIFY_SECONDS` |  | 30 | How long a continuous-verification decision is reused per app session and action |
| `DNB_BOOTSTRAP_ADMIN_EMAIL` | first run | | Creates the tenant and prints a one-time super-admin invite link |
| `DNB_BOOTSTRAP_ORG_NAME` |  | My organization | |
| `SESSION_TTL_MINUTES` / `SESSION_IDLE_MINUTES` |  | 720 / 60 | Portal session absolute / idle lifetime |
| `ACCESS_SESSION_MINUTES` |  | 60 | Application session lifetime |
| `CONNECTOR_OFFLINE_SECONDS` |  | 45 | Heartbeat timeout |
| `DNB_DEMO_MODE` |  | on outside production | Seeds demo data, enables demo helpers. **Refused in production.** |
| `LOG_LEVEL` |  | info | |
| `PORT` / `HOST` |  | 8080 / 127.0.0.1 | Containers use `0.0.0.0` |

## Kubernetes (Helm)

```bash
# 1. Secrets (use External Secrets / Vault / SOPS in real environments)
kubectl create namespace do-not-believe
kubectl -n do-not-believe create secret generic dnb-control-plane \
  --from-literal=DATABASE_URL='postgres://…?sslmode=require' \
  --from-literal=DNB_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  --from-literal=DNB_BOOTSTRAP_ADMIN_EMAIL='you@example.com'

# 2. Control plane
helm upgrade --install dnb ./infra/helm/dnb-platform -n do-not-believe \
  --set publicUrl=https://access.example.com --set ingress.host=access.example.com \
  --set appsDomain=apps.example.com   # DNS: *.apps.example.com → ingress; TLS: wildcard cert in dnb-tls

# 3. First admin: copy the one-time invite link from the logs (valid 24h)
kubectl -n do-not-believe logs deploy/dnb-api | grep inviteUrl
```

Plain manifests equivalent to the chart are in `infra/kubernetes/`. They include a NetworkPolicy, a PodDisruptionBudget, a restricted Pod Security profile, and a read-only root filesystem.

**Replicas:** run 2 or more. The manifests set `DNB_INTERNAL_URL=http://$(POD_IP):8080` from the pod IP, and allow pod-to-pod traffic on 8080 in the NetworkPolicy. The API refuses `/internal/` requests that arrive through the ingress (they carry `X-Forwarded-For`); no nginx snippet annotation is needed (ingress-nginx rejects them by default). Session, tenant, agent and per-account sign-in budgets are counted cluster-wide; the plain per-IP limits are enforced per replica, so their effective value is replicas × limit.

## Device mTLS (optional, recommended)
1. Download the device CA: Devices → Settings, or `GET /api/devices/ca.pem` as an admin. Store it as the secret `dnb-device-ca` (`ca.crt`).
2. Require client certificates **only on the device-agent path**, so browsers are never prompted. With ingress-nginx, use a separate Ingress for `/api/device-agent`:
   ```yaml
   metadata:
     annotations:
       nginx.ingress.kubernetes.io/auth-tls-secret: do-not-believe/dnb-device-ca
       nginx.ingress.kubernetes.io/auth-tls-verify-client: "optional"   # enrollment happens before a cert exists
       nginx.ingress.kubernetes.io/auth-tls-pass-certificate-to-upstream: "true"
   spec:
     rules: [{ host: access.example.com, http: { paths: [{ path: /api/device-agent, pathType: Prefix, backend: { service: { name: dnb-api, port: { name: http } } } }] } }]
   ```
3. Set `DNB_CLIENT_CERT_HEADER=ssl-client-cert`.
4. Optionally turn on Settings → "Require a device certificate".

## Connectors
Generate a token in the console for the number of replicas you will run, then use the Docker, Kubernetes or Helm command shown there (see [connector-model.md](connector-model.md)). Deploy at least two connectors per group. The Kubernetes and Helm options use a StatefulSet with a small persistent volume per replica, so restarts keep their credential.

## Docker Compose (local full stack)
```bash
cp .env.example .env
echo "POSTGRES_PASSWORD=$(openssl rand -hex 16)" >> .env
echo "DNB_ENCRYPTION_KEY=$(openssl rand -base64 32)" >> .env
docker compose up --build        # console + API on http://localhost:8080
```
The compose connector reaches the API as `http://api:8080` on the private compose network, which it allows only because compose sets `DNB_ALLOW_INSECURE_CONTROL_PLANE=true`. Real connectors always use https.

## Database migrations
Migrations in `apps/api/src/db/migrations/*.sql` are applied automatically at startup, in order, each in a transaction, and recorded in `schema_migrations`. Replicas starting together are serialized by a Postgres advisory lock, so each migration (and the first-run tenant bootstrap) runs exactly once. To run them separately (recommended for production change windows): `npm run migrate -w @dnb/api`. Migrations are forward-only. Write additive changes and backfill, then remove old columns in a later release.

## Post-deploy smoke checks
```bash
curl -fsS https://access.example.com/healthz
curl -fsS https://access.example.com/readyz
curl -fsS https://access.example.com/api/openapi.json | jq .info.version
```
Then:
1. Sign in as an admin.
2. Open Onboarding and confirm the connector is healthy.
3. Run "Test connectivity" on one app.
4. Open one app from the portal.
5. Audit log → Verify integrity.

## Upgrades and rollback
Images are immutable and versioned. Take a backup, then `helm upgrade` (migrations run on start). To roll back, `helm rollback` to the previous image. Because migrations are additive, the older version keeps working (tested on every change with the previous release and the new code side by side on one database). If a migration must be reverted, restore from the pre-upgrade backup (operations.md).

## Security notes for production

- **Apps domain:** use a dedicated domain for `DNB_APPS_DOMAIN`, ideally a separate registrable domain (e.g. `example-apps.com`), never the console host or its parent. Platform cookies are `__Host-` prefixed on HTTPS, so sibling app origins cannot toss them.
- **Upstream identity headers** are version 2 (see architecture.md §4.2): update apps that verified the v1 signature.
- **Connector:** refuses link-local and cloud-metadata destinations (e.g. 169.254.169.254) even if an app is configured with one. Set `DNB_ALLOW_LINK_LOCAL=true` on the connector only for appliances that really live on link-local addresses.
- **MDM/EDR webhooks** match devices by platform device id or by an admin-bound MDM serial (Devices → device → MDM serial). Serials reported by the device agent are not trusted.
- **SCIM tokens** can be bound to an identity provider (`idpId`): only then do emails of users provisioned by that token count as verified for sign-in through that IdP.
- **Connector upgrades:** connectors from before the streaming data path still work, but web traffic through them uses the long-poll fallback (bodies ≤ 10 MiB, buffered). Upgrade connectors to get streaming, unlimited downloads and per-stream flow control. HTTPS apps must present a certificate the control plane trusts (`NODE_EXTRA_CA_CERTS` for an internal CA).

## Several organizations in one deployment (operator API)

Self-hosted installs usually serve one organization (created on first start from `DNB_BOOTSTRAP_ADMIN_EMAIL`). One deployment can also serve several (subsidiaries, business units, an IT service provider's clients, or later managed hosting), each isolated by row-level security. The operator API manages them and also recovers a locked-out admin.


- Set `DNB_PLATFORM_TOKEN` (≥ 32 random characters, in your secret store) to enable the operator API. Create a tenant:
  `curl -H "Authorization: Bearer $DNB_PLATFORM_TOKEN" -d '{"name":"Acme","slug":"acme","adminEmail":"it@acme.com","domains":["acme.com"],"quotas":{"maxUsers":5000,"requestsPerMinute":60000}}' -H 'content-type: application/json' https://access.example.com/platform/v1/tenants`
  Send the returned one-time `adminInviteUrl` to the customer's admin, and give their users the `loginUrl` (`/login?org=acme`). Users sign in by email alone once the domain is verified.
- **Database role for row-level security.** Migrations create the NOLOGIN role `dnb_app` and grant it to the migrating user; the app runs every query as `dnb_app`. If the database user can't `SET ROLE dnb_app`, the server logs a warning at start. Policies still apply to a non-superuser owner (FORCE RLS), but a superuser would bypass them.
- Block `/platform/` at the public ingress if operators reach it only from an internal network.

## AI agents

- Agents call apps with `Proxy-Authorization: Bearer <token>`. Some edges strip `Proxy-Authorization` (it is hop-by-hop in HTTP/1.1). Either configure your ingress to pass it through, or have agents send `Authorization: Bearer dnba_…` instead; in that case the app does not receive its own `Authorization` header.
- Expose `/oauth2/token` and `/oauth2/revoke` on the console host. They are rate-limited (120/min per IP).

## Key rotation runbook

- **Local KEK.**
  1. Generate a new key (`openssl rand -base64 32`).
  2. Set it as `DNB_ENCRYPTION_KEY`, and move the old one to `DNB_ENCRYPTION_KEYS_PREVIOUS`.
  3. Roll the deployment.
  4. Run `npm run keys -- rotate-kek` (or `POST /platform/v1/keys/rotate-kek`).
  5. Check `npm run keys -- status` (every data key shows the new `kek_id`), then remove the old key.

  Keep `DNB_ENCRYPTION_KEY`'s *original* value available as long as `legacyV1Secrets` > 0. Start-up migrates them automatically.
- **Vault Transit.** `vault write -f transit/keys/<name>/rotate`, then `rotate-kek`. The app's Vault policy needs `update` on `transit/encrypt/<name>` and `transit/decrypt/<name>`, and `read` on `transit/keys/<name>`.
- **Tenant data key.** Settings → Data encryption → Rotate, or `POST /platform/v1/tenants/:id/rotate-key`.
- **Upgrading from before key management.** The replica-to-replica HMAC key now derives from the system data key, so during a rolling upgrade old and new replicas reject each other's internal calls. Upgrade all replicas together, or accept a short degradation of cross-replica forwarding.

## Device agent rollout

- **Users:** portal → My device → *Install the device agent* → run the shown `dnb-agent enroll …` command, then install the service (`apps/agent/packaging`).
- **Fleets:** deliver the agent and the service with your MDM (Intune, Jamf), and have users run the enroll command once. Pair this with MDM webhooks that attest *managed*.
- Numeric settings (`PORT`, `SESSION_*`, `DNB_*_PER_MINUTE`, …) are validated at startup: a typo stops the service with a clear message instead of becoming an unlimited/NaN value.
- Apps served over https by an internal CA: add that CA to the gateway's trust store with `NODE_EXTRA_CA_CERTS=/path/ca.pem` (mount it in the API pods). Without it the user sees "the application's security certificate is not trusted" and the log names the TLS error.
- The default posture profile requires *managed*: freshly enrolled devices stay `blocked` until an admin or MDM attests them. Adjust it in Settings → Device posture.

## Audit retention and disaster recovery runbooks

- **Partitions.** Created automatically ahead of time. Run `npm run audit -- partitions` from a monthly cron for safety. Events that land in the default partition are still safe, but can't be retained by month.
- **Retention**, as the database owner: `npm run audit -- retain --months 13 --archive-dir /secure/archive`. It refuses if a SIEM destination is behind (`--force` to override) or if a chain is broken. Copy the archives to WORM storage (e.g. S3 Object Lock). Prove one later with `npm run audit -- verify-archive <file>`.
- **Backups.** Use continuous WAL archiving / point-in-time recovery (managed Postgres: enable PITR) for an RPO of minutes. For a nightly, encrypted, provider-independent copy in an S3-compatible bucket, set `backup.enabled=true` in the Helm chart (a `dnb-backup` CronJob; secret keys listed in `templates/backup-cronjob.yaml`; restore as in [operations.md](operations.md#backup-and-restore)). **Never** store `DNB_ENCRYPTION_KEY` (or Vault tokens) with the backups: a backup without the KEK reveals no secrets.
- **Drill** (quarterly): `DNB_DR_PG_URL=postgres://…/postgres npm run dr-drill`. Record the timings in your BCP; the last result is in `docs/perf/dr-drill-latest.json`.

## Browser ↔ device proof (mTLS on app domains)

1. Export the tenant device CAs: `curl -H "Authorization: Bearer $DNB_PLATFORM_TOKEN" https://access.example.com/platform/v1/device-cas.pem > ca.crt`, then `kubectl create secret generic dnb-device-cas --from-file=ca.crt`. Browsers only offer certificates from CAs in this list, so re-export it when tenants are added.
2. Helm: `--set deviceMtls.enabled=true`. This sets optional client certificates on the ingress, forwards them as `ssl-client-cert`, and sets `DNB_CLIENT_CERT_HEADER`.
3. Put each device's certificate and key into the browser's store (an MDM certificate profile, or manually). The agent doesn't install them yet.
4. Settings → Device posture → *Require browsers to present the device certificate*.
