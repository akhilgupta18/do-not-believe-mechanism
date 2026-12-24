# Configuration

Most things are set in the console under **Settings**. This page lists what the person running the server sets.

**Contents:** [Where to set it](#where-to-set-it) · [Required](#required) · [Addresses](#addresses) · [Traffic and proxies](#traffic-and-proxies) · [Encryption keys](#encryption-keys) · [Email, updates, backups](#email-updates-and-backups) · [Monitoring and operator access](#monitoring-and-operator-access) · [Sessions](#sessions) · [Limits](#limits) · [Several replicas](#several-replicas) · [Development](#development-only) · [Connector](#connector) · [Device agent and client](#device-agent-and-client) · [Backup service](#backup-service)

## Where to set it

The control plane reads environment variables when it starts. A wrong value stops it with a message that names the setting, and [diagnostics](operations.md#diagnostics) reports unknown names as probable typos.

**One server:** edit `.env`, then run `docker compose up -d`. The most used settings have a short name there, shown below as *`.env`*. For the others, create `docker-compose.override.yml` next to `docker-compose.yml`. Your changes then survive upgrades:

```yaml
services:
  api:
    environment:
      DNB_MAX_UPLOAD_MB: "4096"
```

**Kubernetes:** use the Helm value where there is one, shown as *Helm*. Add any other variable to the secret `dnb-control-plane` and restart with `kubectl -n do-not-believe rollout restart deploy/dnb-api`.

## Required

| Variable | `.env` | Helm | Meaning |
|---|---|---|---|
| `DATABASE_URL` | built from `DNB_DB_PASSWORD` | secret | PostgreSQL 16, 17 or 18, such as `postgres://dnb:…@host:5432/dnb?sslmode=require`. The user must not be a superuser |
| `DNB_ENCRYPTION_KEY` | `DNB_ENCRYPTION_KEY` | secret | Protects the secrets in the database. 32 random bytes: `openssl rand -base64 32`. **Keep a copy elsewhere: without it they are lost** |
| `PUBLIC_URL` | `CONSOLE_HOST` | `publicUrl` | Address of the portal and console, `https://…` |
| `DNB_APPS_DOMAIN` | `APPS_DOMAIN` | `appsDomain` | Web apps open at `https://<name>.<this domain>`. Needs a wildcard DNS record, and must not contain the console's host name |
| `NODE_ENV` | set | set | `production` turns on the safety checks: no demo data, https only, no missing keys |

**First start only:** `DNB_BOOTSTRAP_ADMIN_EMAIL` (`ADMIN_EMAIL`) creates your organization and writes an invitation link to the log. `DNB_BOOTSTRAP_ORG_NAME` (`ORG_NAME`) is its name.

## Addresses

| Variable | Default | Meaning |
|---|---|---|
| `WEB_ORIGIN` | origin of `PUBLIC_URL` | Only if the console is served from another address than the API |
| `DNB_WEB_DIST` | set in the image | Folder with the built console |
| `PORT`, `HOST` | `8080`, `127.0.0.1` (image: `0.0.0.0`) | Where the API listens |
| `DNB_CONNECTOR_IMAGE` | the published image of this version | Shown in the connector commands. Set it if you use your own registry |

## Traffic and proxies

| Variable | Default | Meaning |
|---|---|---|
| `TRUST_PROXY` (Helm `trustProxy`) | `false`; both installations set `true` | How many proxies in front of DNB to believe about the visitor's address. `true` means exactly one. A number or a list of networks is possible. **Too high, and visitors can fake their address** |
| `DNB_GEO_HEADER` (Helm `geoHeader`) | none | Header with the visitor's country, such as `cf-ipcountry`, for rules about countries. Only if your proxy always sets and overwrites it |
| `DNB_CLIENT_CERT_HEADER` (Helm `deviceMtls`) | none | Header with the verified device certificate ([Devices](guides/devices.md#6-bind-browsers-to-devices-optional)). Only if your proxy always overwrites it |
| `DNB_CONNECTOR_CERT_REQUIRED` (Helm `deviceMtls.requireConnectorCertificates`) | `false` | `true`: a connector that has a certificate must present it through the ingress; its secret alone is refused. Needs `DNB_CLIENT_CERT_HEADER` (DNB doesn't start without it). Turn it on only if every connector reaches the API through that ingress ([details](connector-model.md#credentials)) |
| `ACME_DIRECTORY` (one server, in `.env`) | Let's Encrypt | Another certificate authority that speaks ACME, as an https address |
| `DNB_MAX_UPLOAD_MB` | `1024` | Largest upload to an app |
| `DNB_UPSTREAM_IDLE_SECONDS` | `120` | An app that sends nothing for this long ends with an error |
| `NODE_EXTRA_CA_CERTS` | none | File with the certificates of your own certificate authority, for apps and mail servers that use it. [How to add it](#trust-your-own-certificate-authority) |

### Trust your own certificate authority

On one server, put `ca.pem` next to `docker-compose.yml` and add this to `docker-compose.override.yml`:

```yaml
services:
  api:
    environment: { NODE_EXTRA_CA_CERTS: /etc/dnb/ca.pem }
    volumes: ["./ca.pem:/etc/dnb/ca.pem:ro"]
```

On Kubernetes, put it into a ConfigMap (`kubectl -n do-not-believe create configmap extra-ca --from-file=ca.crt=ca.pem`) and set `extraCaCerts=extra-ca` in the chart. The connector's chart has the same setting.

## Encryption keys

| Variable | Default | Meaning |
|---|---|---|
| `DNB_ENCRYPTION_KEYS_PREVIOUS` | none | Old keys, separated by commas, while you [change the key](operations.md#change-the-encryption-key) |
| `DNB_KMS_PROVIDER` | `local` | `vault-transit` keeps the key in HashiCorp Vault instead |
| `DNB_VAULT_ADDR`, `DNB_VAULT_TOKEN`, `DNB_VAULT_TRANSIT_KEY` | none | Required for `vault-transit` |
| `DNB_VAULT_TRANSIT_MOUNT`, `DNB_VAULT_NAMESPACE` | Vault's defaults | Optional for `vault-transit` |

## Email, updates and backups

| Variable | `.env` | Helm | Meaning |
|---|---|---|---|
| `DNB_SMTP_ALLOWED_HOSTS` | `SMTP_ALLOWED_HOSTS` | `smtpAllowedHosts` | Mail servers with an *internal* address that **Settings → Email** may use: `host` or `host:port`, separated by commas. Public mail servers need nothing here |
| `DNB_UPDATE_URL` | `UPDATE_URL` | `updateUrl` | Where to look for new versions and known vulnerabilities, twice a day. Empty: DNB contacts nobody ([Updates](operations.md#updates)) |
| `DNB_BACKUP_MAX_AGE_HOURS` | `BACKUP_MAX_AGE_HOURS` (26) | `backup.maxAgeHours` (26) | Warn when the last good backup is older. `0` turns the warning off. On Kubernetes nothing watches backups unless `backup.enabled` is set: no warning then says nothing |

## Monitoring and operator access

| Variable | `.env` | Default | Meaning |
|---|---|---|---|
| `DNB_METRICS_TOKEN` | `DNB_METRICS_TOKEN` | none | Token for `/metrics`. Without it, only private addresses get an answer |
| `DNB_OPERATOR_TENANT` | `DNB_OPERATOR_TENANT` | the first organization | The organization that runs the installation (its short name). Only its super admins see installation-wide state: backups, the running version, and those checks in the security score. Set it when you host [several organizations](multiple-organizations.md) |
| `DNB_PLATFORM_TOKEN` | `DNB_PLATFORM_TOKEN` | none | Turns on the [operator API](multiple-organizations.md). At least 32 random characters: `openssl rand -hex 32` |
| `LOG_LEVEL` | `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `CONNECTOR_OFFLINE_SECONDS` | – | `45` | A connector that is silent for this long counts as offline |
| `DNB_AUDIT_ANCHOR_MINUTES` | – | `60` | How often a checkpoint of the audit log is sent to your log system |
| `DNB_AUDIT_EXPORT_BATCH` | – | `1000` | Rows read at a time during an export |

## Sessions

| Variable | Default | Meaning |
|---|---|---|
| `SESSION_TTL_MINUTES` | `720` | People sign in again after 12 hours |
| `SESSION_IDLE_MINUTES` | `60` | … or after an hour without using the portal or an app. A page that is only open doesn't count. An app that was opened closes after the same time without use |
| `ACCESS_SESSION_MINUTES` | `60` | How long one opened app stays open before it is opened anew. Transfers and WebSockets still running then are cut off |
| `DNB_REVERIFY_SECONDS` | `30` | How long a decision is reused while someone works. Changes to people, devices and rules apply at once anyway |
| `DNB_AUTH_CACHE_SECONDS` | `15` | How long other facts are remembered. `0` turns this off |

## Limits

Requests per minute. The defaults suit offices where everyone shares one internet address.

| Variable | Default | Counts per |
|---|---|---|
| `DNB_RATE_LIMIT_PER_MINUTE` | `6000` | internet address |
| `DNB_SESSION_RATE_PER_MINUTE` | `1200` | signed-in browser |
| `DNB_APP_SESSION_RATE_PER_MINUTE` | `6000` | opened app |
| `DNB_AGENT_RATE_PER_MINUTE` | `600` | AI agent, unless its rule says otherwise |
| `DNB_AGENT_TOTAL_RATE_PER_MINUTE` | `12000` | all AI agents of an organization together (`0` = no limit). Never more than half of the organization's own limit |
| `DNB_SIGNIN_IP_PER_MINUTE` | `300` | internet address, when signing in |
| `DNB_SIGNIN_ACCOUNT_PER_MINUTE` | `10` | password attempts for one account from one address |
| `DNB_SIGNIN_DISCOVERY_MISSES_PER_MINUTE` | `30` | attempts to find an organization that doesn't exist, per address |

| Variable | Default | Meaning |
|---|---|---|
| `DNB_AGENT_DENY_THRESHOLD` | `20` | Refusals in 5 minutes after which an AI agent is suspended |
| `DNB_AGENT_SWARM_THRESHOLD` | `100` | Refusals of all agents of an organization together in 5 minutes that count as an attack: an alert, and stricter suspension for 15 minutes |
| `DNB_IMPACT_MAX_EVALUATIONS` | `20000` | Size limit of a policy's impact preview. Beyond it, the preview is marked as partial |

## Several replicas

| Variable | Default | Meaning |
|---|---|---|
| `DNB_INTERNAL_URL` | none; the Helm chart sets it | How the other replicas reach this one, such as `http://10.0.0.5:8080` |
| `DATABASE_POOL_MAX` | `10` | Database connections per replica. Each replica uses up to four more (two that listen for changes, two for upkeep), and an update runs one replica more for a while. So (replicas + 1) × (this + 4) must stay below PostgreSQL's `max_connections` |

## Development only

Production refuses demo mode and ignores the override for private addresses.

| Variable | Meaning |
|---|---|
| `DNB_DEMO_MODE`, `DNB_SEED` | Demo data and helpers. On by default only outside production with a local `PUBLIC_URL` (localhost); `true` forces it on, never in production |
| `DNB_DATA_DIR`, `DNB_DEV_KEY_FILE`, `DNB_DEMO_TOKEN_FILE` | Where the demo keeps its files |
| `DNB_ALLOW_PRIVATE_IDP_URLS` | Identity providers and webhooks on private addresses |

## Connector

| Variable | Meaning |
|---|---|
| `DNB_CONTROL_PLANE_URL` | Your console's address, `https://…` |
| `DNB_ENROLLMENT_TOKEN` | Token from the console, for the first start only |
| `DNB_CONNECTOR_NAME` | Name in the console. Default: the host name |
| `DNB_STATE_DIR` | Where it keeps its credential |
| `DNB_ALLOW_LINK_LOCAL` | `true` allows apps on link-local addresses (`169.254.…`). Only for devices that really live there |
| `DNB_ALLOW_LOOPBACK_NAMES` | The connector reaches its own host (loopback) only when the app's address is written as `127.0.0.1`, `::1` or `localhost`, which only security admins may publish. `true` also allows other names that resolve there, such as an entry in `/etc/hosts` |
| `DNB_ALLOW_INSECURE_CONTROL_PLANE` | `true` allows `http://`. Only for the local demo |

## Device agent and client

| Variable | Meaning |
|---|---|
| `DNB_AGENT_STATE_DIR` | Where the agent keeps its identity. Default: `/var/lib/dnb-agent` (Linux, as root), `/Library/Application Support/dnb-agent` (macOS, as root), `%ProgramData%\DoNotBelieve\agent` (Windows) |
| `DNB_AGENT_EDR_PROCESSES` | More program names that count as endpoint protection, separated by commas |
| `DNB_URL` | Default address for `dnb connect` |

## Backup service

| `.env` | Default | Meaning |
|---|---|---|
| `BACKUP_AGE_RECIPIENTS` | none | Public keys that backups are encrypted for. **Without one there are no backups** |
| `BACKUP_SCHEDULE_UTC` | `02:30` | When, every day |
| `BACKUP_KEEP_DAILY`, `BACKUP_KEEP_WEEKLY` | `7`, `4` | How many to keep |
| `BACKUP_S3_BUCKET`, `BACKUP_S3_PREFIX`, `BACKUP_S3_ENDPOINT`, `BACKUP_S3_REGION` | none (prefix: `dnb`) | A second copy in any S3-compatible storage |
| `BACKUP_S3_ACCESS_KEY_ID`, `BACKUP_S3_SECRET_ACCESS_KEY` | none | A key for this bucket only: list, read, write and delete |

Helm: the values under `backup`. The keys of its secret are listed at the top of `infra/helm/dnb-platform/templates/backup-cronjob.yaml`. [How backups work](operations.md#backup-and-restore).
