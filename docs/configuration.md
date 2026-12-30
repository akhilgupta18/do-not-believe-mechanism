# Configuration

Most things are set in the console under **Settings**. This page lists what the person running the server sets.

**Contents:** [Where to set it](#where-to-set-it) · [Required](#required) · [Addresses](#addresses) · [Traffic and proxies](#traffic-and-proxies) · [Encryption keys](#encryption-keys) · [Email, updates, backups](#email-updates-and-backups) · [Monitoring and operator access](#monitoring-and-operator-access) · [Sessions](#sessions) · [Limits](#limits) · [Several replicas](#several-replicas) · [Development](#development-only) · [Connector](#connector) · [Device agent and client](#device-agent-and-client) · [Backup service](#backup-service)

## Where to set it

The control plane reads environment variables when it starts. A wrong value stops it with a message that names the setting, and [diagnostics](operations.md#diagnostics) reports unknown names that start with `DNB_` as probable typos.

**One server:** edit `.env`, then run `docker compose up -d`. The most used settings have a short name there, shown below as *`.env`*. For the others, create `docker-compose.override.yml` next to `docker-compose.yml`. Your changes then survive upgrades. DNB runs there as two services, `api` (signing in, portal, console) and `traffic` (the apps, connectors, SSH and databases): give a setting to **both**, as here. A setting that is only given to `api` changes nothing for the apps.

```yaml
services:
  api: &dnb
    environment:
      DNB_MAX_UPLOAD_MB: "4096"
  traffic: *dnb
```

Check with `docker compose config`, which shows what each service gets.

**Kubernetes:** use the Helm value where there is one, shown as *Helm*. Add any other variable to the secret `dnb-control-plane` (what the chart sets itself, such as `PUBLIC_URL` and `WEB_ORIGIN`, can't be changed there: the chart wins) and restart both parts with `kubectl -n do-not-believe rollout restart deploy/dnb-api deploy/dnb-traffic`.

## Required

| Variable | `.env` | Helm | Meaning |
|---|---|---|---|
| `DATABASE_URL` | built from `DNB_DB_PASSWORD` | secret | PostgreSQL 16, 17 or 18, such as `postgres://dnb:…@host:5432/dnb?sslmode=require`. The user must not be a superuser. The address must lead **directly** to PostgreSQL, or to a connection pooler in *session* mode: behind PgBouncer in transaction mode (or similar) the organizations would not be kept apart, and DNB refuses to start |
| `DNB_ENCRYPTION_KEY` | `DNB_ENCRYPTION_KEY` | secret | Protects the secrets in the database. 32 random bytes: `openssl rand -base64 32`. **Keep a copy elsewhere: without it they are lost** |
| `PUBLIC_URL` | `CONSOLE_HOST` | `publicUrl` | Address of the portal and console, `https://…` |
| `DNB_APPS_DOMAIN` | `APPS_DOMAIN` | `appsDomain` | Web apps open at `https://<name>.<this domain>`. Needs a wildcard DNS record, and must not contain the console's host name |
| `NODE_ENV` | set | set | `production` turns on the safety checks: no demo data, https only, no missing keys. Only `production`, `development` and `test` are accepted |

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
| `DNB_GEO_DB` (`.env`: `GEO_DB`, Helm `geoDb`) | none | DNB looks up the visitor's country itself, in a country file (`.mmdb`, also `.gz`): an https address it asks twice a day, or a path. [How](guides/policies.md#rules-about-countries) |
| `DNB_GEO_HEADER` (Helm `geoHeader`) | none | Header with the visitor's country, such as `cf-ipcountry`, for rules about countries. Only if your proxy always sets and overwrites it. DNB then doesn't use `DNB_GEO_DB` |
| `DNB_CLIENT_CERT_HEADER` (Helm `deviceMtls`) | none | Header with the verified device certificate ([Devices](guides/devices.md#6-bind-browsers-to-devices-optional)). Only if your proxy always overwrites it |
| `DNB_CONNECTOR_CERT_REQUIRED` (Helm `deviceMtls.requireConnectorCertificates`) | `false` | `true`: a connector that has a certificate must present it through the ingress; its secret alone is refused. Needs `DNB_CLIENT_CERT_HEADER` (DNB doesn't start without it). Turn it on only if every connector reaches the API through that ingress ([details](connector-model.md#credentials)) |
| `DNB_STRICT_APP_ORIGIN` (`.env` `STRICT_APP_ORIGIN`, Helm `strictAppOrigin`) | `true` | All apps share one domain, so DNB refuses changes that another app's page sends. A change must come from a browser that says it comes from the app's own page. All current browsers do; Safari before 16.4 (2023) and other very old ones may not, nor do scripts that use the cookie of a browser. `false` lets those in, and with them the risk that one app's page changes something in another. Reading and links always work |
| `ACME_DIRECTORY` (one server, in `.env`) | Let's Encrypt | Another certificate authority that speaks ACME, as an https address. A private one needs [one more setting](install-offline.md#3-put-your-certificate-there) |
| Folder `certs` next to `docker-compose.yml` (one server) | empty | A certificate of your own instead: `fullchain.pem` and `privkey.pem`, for the console's name and `*.` with the apps' name. [How](install-offline.md#3-put-your-certificate-there) |
| `DNB_MAX_UPLOAD_MB` | `1024` | Largest upload to an app |
| `DNB_UPSTREAM_IDLE_SECONDS` | `120` | An app that sends nothing for this long ends with an error |
| `NODE_EXTRA_CA_CERTS` | none | File with the certificates of your own certificate authority, for apps and mail servers that use it. [How to add it](#trust-your-own-certificate-authority) |

### Trust your own certificate authority

On one server, put `ca.pem` next to `docker-compose.yml` and add this to `docker-compose.override.yml`:

```yaml
services:
  api: &dnb
    environment: { NODE_EXTRA_CA_CERTS: /etc/dnb/ca.pem }
    volumes: ["./ca.pem:/etc/dnb/ca.pem:ro"]
  traffic: *dnb        # this part speaks to the apps
```

If you have such a file already, add the lines to it: each service may stand there only once. A **connector** needs this only if DNB's own address has a certificate of your authority. Next to the `docker-compose.yml` of the connectors, put `ca.pem` (readable for everybody) and this `docker-compose.override.yml`:

```yaml
services:
  connector-1: &ca
    environment: { NODE_EXTRA_CA_CERTS: /etc/dnb/ca.pem }
    volumes: ["./ca.pem:/etc/dnb/ca.pem:ro"]
  connector-2: *ca
```

With the `docker run` command from the console, add `-e NODE_EXTRA_CA_CERTS=/etc/dnb/ca.pem -v "$PWD/ca.pem:/etc/dnb/ca.pem:ro"`.

On Kubernetes, put it into a ConfigMap (`kubectl -n do-not-believe create configmap extra-ca --from-file=ca.crt=ca.pem`) and set `extraCaCerts=extra-ca` in the chart. The connector's chart has the same setting.

## Encryption keys

| Variable | Default | Meaning |
|---|---|---|
| `DNB_ENCRYPTION_KEYS_PREVIOUS` | none | Old keys, separated by commas, while you [change the key](operations.md#change-the-encryption-key) |
| `DNB_KMS_PROVIDER` | `local` | `vault-transit` keeps the key in HashiCorp Vault instead, `aws-kms` in AWS KMS. A running installation can [move there](operations.md#change-the-encryption-key); `DNB_ENCRYPTION_KEY` stays set |
| `DNB_VAULT_ADDR`, `DNB_VAULT_TOKEN`, `DNB_VAULT_TRANSIT_KEY` | none | Required for `vault-transit`. The address must start with `https://` (`http://` only for a Vault agent on the same computer: `localhost`) |
| `DNB_VAULT_TRANSIT_MOUNT`, `DNB_VAULT_NAMESPACE` | Vault's defaults | Optional for `vault-transit` |
| `DNB_AWS_KMS_KEY` | none | Required for `aws-kms`: the ARN of the key or its alias. DNB finds its role as other AWS programs do (`AWS_…` variables, a service account on EKS, the role of the server). `AWS_ENDPOINT_URL_KMS` and `AWS_ENDPOINT_URL_STS` must start with `https://` (`http://` only for this computer); so must `AWS_CONTAINER_CREDENTIALS_FULL_URI`, except for this computer and Amazon's own addresses for containers (169.254.170.2, 169.254.170.23). Otherwise DNB doesn't start |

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
| `DNB_PLATFORM_APPROVER_TOKEN` | `DNB_PLATFORM_APPROVER_TOKEN` | none | A second operator's token. With it, destroying an organization's keys takes [both tokens](multiple-organizations.md#when-an-organization-leaves). At least 32 characters, different from the first |
| `LOG_LEVEL` | `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `CONNECTOR_OFFLINE_SECONDS` | – | `45` | A connector that is silent for this long counts as offline |
| `DNB_AUDIT_ANCHOR_MINUTES` | – | `60` | How often a checkpoint of the audit log is sent to your log system |
| `DNB_AUDIT_EXPORT_BATCH` | – | `1000` | Rows read at a time during an export |

## Sessions

| Variable | Default | Meaning |
|---|---|---|
| `SESSION_TTL_MINUTES` | `720` | People sign in again after 12 hours |
| `SESSION_IDLE_MINUTES` | `60` | … or after an hour without using the portal or an app. A page that is only open doesn't count. An app that was opened closes after the same time without use |
| `DNB_APP_HEALTH_SECONDS` | `60` | How often a connector checks whether each published app answers, for the portal. `0` turns this off |
| `DNB_MASS_DOWNLOAD_MB` | `1000` | How much someone must take out of one app in about two hours before it can count as [unusual](guides/administrator.md#unusual-activity). `0` turns this off |
| `DNB_RECORDING_DAYS` | `90` | How long [recordings](guides/ssh-and-databases.md#recordings) of SSH and database sessions are kept. `0`: until you delete them |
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

The limits for signing in, for codes and for registrations count over all copies of DNB together.

**Connections.** `DNB_MAX_STREAMS` (default `20000`): how many connections to apps may be open at once through one copy of DNB: web, SSH, databases and Kubernetes together. One organization may have half of them, one person or AI agent at most 1,000. Of these, at most 200 may be tunnels (`dnb connect`) of one person or agent, and 1,000 those of all AI agents of an organization. When it is full, new ones are refused with "try again in a moment", and those that are open go on.

**Bandwidth.** `DNB_PERSON_MBIT` (default `500`): how many Mbit/s one person or AI agent may take through one copy of DNB, both directions together; `0` means no limit. For a whole organization: [`mbitPerSecond`](multiple-organizations.md#add-an-organization).

**Answers nobody reads.** Of one person, 20 downloads may wait unread; of more, the oldest end after 30 seconds, and each ends after ten minutes. A paused download may have to be started again.

**Signed in at the same time.** There is no limit to how many browsers one person uses. They see all of them under **Security → Where you are signed in**, and can end them there.

| Variable | Default | Meaning |
|---|---|---|
| `DNB_AGENT_DENY_THRESHOLD` | `20` | Refusals in 5 minutes after which an AI agent is suspended. All replicas count together |
| `DNB_AGENT_SWARM_THRESHOLD` | `100` | Refusals of all agents of an organization together in 5 minutes that count as an attack (all replicas count together): an alert, and stricter suspension for 15 minutes |
| `DNB_IMPACT_MAX_EVALUATIONS` | `20000` | Size limit of a policy's impact preview. Beyond it, the preview is marked as partial |

## Several replicas

| Variable | Default | Meaning |
|---|---|---|
| `DNB_INTERNAL_URL` | none; Compose and Helm set it | How the other replicas reach this one, such as `http://10.0.0.5:8080`. Required when `DNB_PART` is `api` or `traffic` |
| `DNB_PART` | `all`; Compose and Helm set it | The job of this copy: `api` (signing in, portal, console, rules), `traffic` (the apps, connectors, SSH, databases, Kubernetes) or `all`. [Why](architecture.md#two-parts) |
| `DATABASE_POOL_MAX` | `10` | Database connections per replica. Each replica uses up to six more (four that listen for changes, two for upkeep), and an update runs one replica more of each part for a while. Copies of both parts count. So (replicas of `api` + replicas of `traffic` + 2) × (this + 6) must stay below PostgreSQL's `max_connections`, with some left for backups |

## Development only

Production refuses demo mode and ignores the override for private addresses.

| Variable | Meaning |
|---|---|
| `DNB_DEMO_MODE`, `DNB_SEED` | Demo data and helpers. On by default only outside production with a local `PUBLIC_URL` (localhost) and a database on this computer; `true` forces it on, never in production |
| `DNB_DATA_DIR`, `DNB_DEV_KEY_FILE`, `DNB_DEMO_TOKEN_FILE` | Where the demo keeps its files |
| `DNB_ALLOW_PRIVATE_IDP_URLS` | Identity providers and webhooks on private addresses |

## Connector

| Variable | Meaning |
|---|---|
| `DNB_CONTROL_PLANE_URL` | Your console's address, `https://…` |
| `DNB_ENROLLMENT_TOKEN` | Token from the console, for the first start only |
| `DNB_CONNECTOR_NAME` | Name in the console. Default: the host name |
| `DNB_STATE_DIR` | Where it keeps its credential |
| `DNB_ALLOWED_TARGETS` | What this connector may reach, whatever DNB says: networks, addresses and names with a port, such as `10.20.0.0/16:443,*.corp.internal:443`. Default: every address that DNB names. [How to write it](guides/connectors.md#give-it-a-list-of-its-own) |
| `DNB_ALLOW_LINK_LOCAL` | Single link-local addresses that apps may have, separated by commas, such as `169.254.10.5`. Only for devices that really live there. The metadata services of clouds (`169.254.169.254` and others) stay out of reach; with a wrong value the connector doesn't start |
| `DNB_ALLOW_LOOPBACK_NAMES` | The connector reaches its own host (loopback) only when the app's address is written as `127.0.0.1`, `::1` or `localhost`, which only security admins may publish. `true` also allows other names that resolve there, such as an entry in `/etc/hosts` |
| `DNB_MAX_STREAMS` | How many connections to apps may be open at once. Default: `4096`. When it is full, another connector of the group gets new ones. The computer must allow the program as many open files (`ulimit -n`) |
| `DNB_ALLOW_INSECURE_CONTROL_PLANE` | `true` allows `http://`. Only for the local demo |

## Device agent and client

| Variable | Meaning |
|---|---|
| `DNB_AGENT_STATE_DIR` | Where the agent keeps its identity. Default: `/var/lib/dnb-agent` (Linux, as root), `/Library/Application Support/dnb-agent` (macOS, as root), `%ProgramData%\DoNotBelieve\agent` (Windows) |
| `DNB_AGENT_EDR_PROCESSES` | More program names that count as endpoint protection, separated by commas |
| `DNB_AGENT_TPM` | Linux: which TPM to use, as the `tpm2` commands name it (their TCTI). Default: `device:/dev/tpmrm0` |
| `DNB_URL` | Default address for `dnb connect` |
| `DNB_ID_TOKEN`, `DNB_ID_TOKEN_FILE` | For [services](guides/services.md): the token of the platform the job runs on, or the file it is in. GitHub Actions and Kubernetes (`/var/run/secrets/dnb/token`) need neither |

## Backup service

| `.env` | Default | Meaning |
|---|---|---|
| `BACKUP_AGE_RECIPIENTS` | none | Public keys that backups are encrypted for. **Without one there are no backups** |
| `BACKUP_SCHEDULE_UTC` | `02:30` | When, every day |
| `BACKUP_KEEP_DAILY`, `BACKUP_KEEP_WEEKLY` | `7`, `4` | How many to keep |
| `BACKUP_S3_BUCKET`, `BACKUP_S3_PREFIX`, `BACKUP_S3_ENDPOINT`, `BACKUP_S3_REGION` | none (prefix: `dnb`) | A second copy in any S3-compatible storage |
| `BACKUP_S3_ACCESS_KEY_ID`, `BACKUP_S3_SECRET_ACCESS_KEY` | none | A key for this bucket only: list, read, write and delete |

Helm: the values under `backup`. The keys of its secret are listed in a comment in `infra/helm/dnb-platform/templates/backup-cronjob.yaml`, above `envFrom`. [How backups work](operations.md#backup-and-restore).
