# Operations

For the person who keeps DNB running.

**Something is wrong now?** → [Outage runbook](outage.md#outage-runbook) · [Troubleshooting](troubleshooting.md) · `./diagnostics.sh`

| Routine | Emergencies | Monitoring |
|---|---|---|
| [What to do when](#what-to-do-when) | [Outage runbook](outage.md#outage-runbook) | [Health checks](#health-endpoints) |
| [Upgrade](#upgrade) and [Updates](#updates) | [Break-glass access](outage.md#break-glass-access): single sign-on is down | [Metrics and alerts](#metrics) |
| [Backup and restore](#backup-and-restore) | [Emergency mode](outage.md#emergency-mode): device checks fail | [Logs](#logs) |
| [Email and alerts](#email-and-alerts) | [Runbooks](outage.md#runbooks): connector, refusals, stolen account | [Diagnostics](#diagnostics) for support |
| [Change the encryption key](#change-the-encryption-key) | | [Hardening checklist](#security-hardening-checklist-production) |
| [Audit log retention](#audit-log-retention) | | |
| [Send the audit log to your log system](#send-the-audit-log-to-your-log-system) | | |

## What to do when

| When | Do |
|---|---|
| Every week | Look at **Overview**: backups, offline connectors, top reasons for refusals |
| Every month | Import the [release information](#updates), if it isn't fetched automatically, and upgrade |
| Every 3 months | Test a restore. Sign in with both emergency accounts, then reseal them. Walk through the outage runbook |
| Someone with access to the server leaves | [Change the encryption key](#change-the-encryption-key), the database passwords and the operator token |

## Upgrade

Read the release notes first: **Settings → Version and updates** shows them. They say what changes, whether the database changes, and what to do with the connectors.

### Upgrade one server

1. **Back up:** `docker compose run --rm backup backup`. Note the name it prints.
2. Get the new files, and see which settings are new (here from 0.1.0 to 0.2.0). Your `.env` stays as it is:

   ```bash
   cd dnb/infra/single-server
   git fetch --tags && git diff v0.1.0 v0.2.0 -- .env.example      # add new settings to your .env
   git checkout v0.2.0
   ```

   If git refuses because you changed a file, move your change to [`docker-compose.override.yml`](configuration.md#where-to-set-it) first, or put it aside with `git stash` and back with `git stash pop`.
3. Set `DNB_VERSION` in `.env`, then:

   ```bash
   docker compose pull && docker compose up -d
   ```

4. [Check](#check-after-an-upgrade-or-restore).
5. Upgrade the [connectors](guides/connectors.md#upgrade) as the release notes say.

**Go back** to the version you came from. This loses all changes since the backup:

```bash
docker compose stop api
git checkout v0.1.0                # the version you came from; set it as DNB_VERSION in .env, too
```

Restore the backup from step 1 as in [Restore](#restore-one-server), step 2, with its name instead of `latest`. Then run `docker compose up -d`, so that the gateway and the backup service go back, too.

### Upgrade Kubernetes

1. Take a backup or note the time for your database's point-in-time recovery.
2. Get the charts of the new release and run `helm upgrade dnb ./infra/helm/dnb-platform -n do-not-believe --reset-then-reuse-values`. It keeps your settings and adds the new chart's (with `--reuse-values` a new chart can fail).
3. [Check](#check-after-an-upgrade-or-restore).

**Go back:** `helm -n do-not-believe rollback dnb`, and restore the database from step 1.

To apply the database changes separately, for example in a maintenance window, run `node apps/api/src/db/cli.ts migrate` in the new API image with the same environment.

### Check after an upgrade or restore

```bash
curl -fsS https://access.example.com/healthz
curl -fsS https://access.example.com/readyz
```

1. Sign in as administrator. **Overview** shows no new warnings.
2. **Connectors**: all healthy.
3. Open one app from the portal.
4. **Audit log → Verify integrity**.

## Updates
**Settings → Version and updates** compares the running version with the list of releases and known vulnerabilities that is published with every release (`dnb-releases.json`). The file is signed; DNB refuses one that was changed, is older than the one it has, or comes from someone else.

Two ways to get it in:
- **By hand (default, also without internet access):** download `dnb-releases.json` from the release page on any computer, then **Import release file** (super admins). Do it monthly: after 60 days the console says that the information is old.
- **Automatically, twice a day:** the operator sets `UPDATE_URL` in `.env` (Helm: `updateUrl`) to the https address of the file, for example `https://github.com/akhilgupta18/do-not-believe-mechanism/releases/latest/download/dnb-releases.json`, or a copy on an internal server. The request carries nothing about your installation. Without this setting DNB contacts nothing.

| What it finds | Where you see it |
|---|---|
| A known vulnerability in the running version | Overview (super admins) and Settings; an alert by email, Slack or Teams (*Vulnerabilities*), once per advisory; audit event `system.vulnerable_version`; `dnb_known_vulnerabilities` and the `DNBKnownVulnerability` alert; the diagnostics report |
| A version that gets no fixes any more | Overview and Settings |
| A newer version, or older connectors | Settings only |

`dnb_build_info{version="…"}` shows which version each replica runs. How to upgrade and go back: [Upgrade](#upgrade).

## Backup and restore
State lives entirely in PostgreSQL, plus secrets in your secret manager.

### Built-in backups (`dnb-backup`)
The single-server stack runs a `backup` service (Helm: `backup.enabled`, a CronJob). Every day at `BACKUP_SCHEDULE_UTC` (and at start-up when the last good backup is over 24 hours old) it takes a `pg_dump -Fc`, checks that the archive is readable, encrypts it with [age](https://age-encryption.org) and writes it to the `backups` volume and, if configured, an S3-compatible bucket. It keeps the newest backup of each of the last 7 days plus one per week for 4 weeks (`BACKUP_KEEP_DAILY`, `BACKUP_KEEP_WEEKLY`), and every backup of the last 48 hours.

- **Encryption:** backups are encrypted to an age **public** key. The server can write backups but cannot read them, so a stolen backup or bucket does not expose the database. The **private** key is needed only to restore: keep it offline (password manager, safe), never on the server. Losing it makes every backup unreadable.
- **Set up:** `docker compose run --rm --no-deps backup keygen` prints a key pair (DNB writes it to no file; clear your terminal afterwards). Put the public key in `.env` as `BACKUP_AGE_RECIPIENTS` (several keys, comma separated, let more than one person restore), store the private key, then `docker compose up -d`. Check with `docker compose run --rm backup check`, and take a first backup with `docker compose run --rm backup backup`.
- **Off-site:** set `BACKUP_S3_BUCKET` (plus `BACKUP_S3_ENDPOINT` for anything but AWS) and an access key for that bucket only: list, read (for a restore), write and delete. Whoever has it can delete the copies or plant a false one, so turn on versioning or object lock in the bucket, and compare the `sha256` a restore prints with the one the backup logged. Without a bucket, the backups are on the same disk as the database: copy the `backups` volume elsewhere.
- **Monitoring:** each run is recorded. The console overview warns super admins when no backup has succeeded in `BACKUP_MAX_AGE_HOURS` (default 26) or the last one failed. `/metrics` exports `dnb_backup_last_success_timestamp_seconds` and `dnb_backup_last_run_ok`, and the alerts `DNBBackupMissing` and `DNBBackupFailed` are in `infra/observability/prometheus-alerts.yaml`. When a backup fails, `docker compose logs backup` says why.
- **List:** `docker compose run --rm backup list`.
- **What is not in the backup:** `DNB_ENCRYPTION_KEY` (keep a copy, separately) and, on the single server, the `certificates` volume (certificates are re-issued automatically if lost).

#### Restore one server

1. On the server: `docker compose stop api`. The restore refuses while the API is connected.
2. **From your own computer**, where the private key is. Put the line `AGE-SECRET-KEY-…` from your password manager into a file `private-key.txt`, and delete the file afterwards. This way the key is never stored on the server:

   ```bash
   ssh you@server 'cd dnb/infra/single-server && docker compose run --rm -T backup restore latest' < private-key.txt
   ```

   (If you ran `setup.sh` with `sudo`, write `sudo docker compose`.) Without `--yes` nothing is changed: it decrypts and checks the backup, prints its name and `sha256`, and ends with a line that asks for `--yes`. **Compare that with the line of the same name in the log** (`docker compose logs backup`, or your log archive): encryption doesn't prove who made a file, and someone with the bucket's key could have put another one there. A restore runs what is in it as the database's administrator. Then run it with that name:

   ```bash
   ssh you@server 'cd dnb/infra/single-server && docker compose run --rm -T backup restore <name> --yes' < private-key.txt
   ```

   You can name a backup from `list` instead of `latest`. If the server was rebuilt, `latest` also finds backups that exist only in the bucket. The restore decrypts the backup, checks it, restores it into a separate database (`dnb_restoring`) and only then swaps it in, so a restore that fails leaves the current database untouched. It needs free disk space for both databases while it runs. Roles are recreated if the PostgreSQL server is new.
3. `docker compose start api` with the same `DNB_ENCRYPTION_KEY`. If this version is newer than the backup, it updates the database by itself.
4. Sign in (everyone has to: the restore ends all sessions and agent tokens), then **Audit log → Verify integrity**.
5. **Repeat what you revoked or disabled since the backup** (people, devices, connectors, agents, passkeys, SCIM tokens): the restore made it active again.

#### Restore on Kubernetes

If your database has point-in-time recovery, use that. To restore a copy made by the backup job instead, its database role must be able to create databases and roles (we tested with a superuser). On a **new** database server, first create the role `dnb` as in [Prepare the database](install-kubernetes.md#2-prepare-the-database). The restore creates the other roles the backup names, without a password: give `dnb_backup` its password again afterwards (`ALTER ROLE dnb_backup LOGIN BYPASSRLS PASSWORD '…'`, and `GRANT pg_read_all_data TO dnb_backup`).

```bash
kubectl -n do-not-believe scale deploy/dnb-api --replicas=0
kubectl -n do-not-believe apply -f infra/kubernetes/restore.yaml                # latest; to choose one, edit it first
kubectl -n do-not-believe attach -i dnb-restore < private-key.txt
kubectl -n do-not-believe logs dnb-restore                                      # "restore OK"
kubectl -n do-not-believe delete pod dnb-restore
kubectl -n do-not-believe scale deploy/dnb-api --replicas=2
```

Then do steps 4 and 5 above.

`make backup-drill` (and CI, on every change) runs the whole thing: back up to a bucket, destroy the database and the local copy, restore onto a new PostgreSQL, sign in with the old password.

### With a managed database

Its point-in-time recovery (7 to 35 days) comes first. `dnb-backup` adds encrypted copies that don't depend on the provider. Test a restore every 3 months, into a test environment, and run [these checks](#check-after-an-upgrade-or-restore).

<details>
<summary>Restore a file you made yourself with <code>pg_dump -Fc</code></summary>

1. Provision Postgres and run `pg_restore -d "$DATABASE_URL" --clean --if-exists dnb-YYYY-MM-DD.dump`.
2. **End the sessions the backup brought back**, before you start the API: `UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL; UPDATE access_sessions SET terminated_at = now() WHERE terminated_at IS NULL; UPDATE agent_tokens SET revoked_at = now() WHERE revoked_at IS NULL;` (`dnb-backup restore` does this by itself.)
3. Start the API with the same `DNB_ENCRYPTION_KEY`. If this version is newer than the backup, it updates the database by itself.
4. Repeat what you revoked since the backup. Connectors reconnect on their own.
5. Call `GET /api/audit/verify` and record the result.

</details>

## Email and alerts
Each organization sends through its own mail server. Without one, nothing is emailed and the console shows invitation links to copy.

- **Set up:** Settings → Email, as a super admin: server, encryption, username and password, and a sender address the server may send from. **Send test email** goes to you.
- **Use an app password or a send-only account, never a person's own mailbox password.** DNB has to present the password to the mail server, so it is stored encrypted (AES-256-GCM with the organization's key), not hashed: someone with both the database and the master key could read it. Either can be revoked without affecting anyone's own sign-in. Prefer a send-only account: with some providers an app password can also read the mailbox.
- **Not supported:** Microsoft 365 and Google accounts that only allow OAuth sign-in. Use an SMTP relay, an app password or a mail service such as Amazon SES.
- **Rules:** the certificate is always verified (internal CA: `NODE_EXTRA_CA_CERTS`). Ports 25, 465, 587 and 2525. A server on an internal address must first be allowed by the operator with `DNB_SMTP_ALLOWED_HOSTS` (single server: `SMTP_ALLOWED_HOSTS` in `.env`; Helm: `smtpAllowedHosts`); only such a relay may be used without encryption, and never with a password. Changing the server or username needs the password again.
- **Invitations** are emailed when you invite someone. The link is also shown once, in case the email does not arrive. **Invite again** on the user's page sends a new link; the old one stops working.
- **Alerts** start as soon as email is set up: emergency accounts and emergency mode, locked accounts (`user.locked`), suspended AI agents, many agents misbehaving together, use of the kill switch, connectors going offline and coming back, failed, overdue or recovered backups (where backups are monitored), policy requests waiting for approval, known vulnerabilities, and attempts to work unseen: audit streaming paused, redirected, removed or failing, and changes to the mail server or alerts. Also: resets of someone's sign-in and refused identity checks, computers reported lost, known-bad files, copied credentials of connectors and computers, email domains whose DNS record is gone, and access requests. Whoever got alerts until now is told the old way when alerts are turned off, narrowed or sent through another mail server or webhook. They go to all active super admins and security admins; add other addresses or turn kinds off under Settings → Alerts by email.
- **Slack and Teams:** Settings → Alerts in Slack and Teams → **Add channel**, then **Send test**. Works with or without email, up to 10 channels, each with its own kinds of alert.
  - *Slack:* create an app at api.slack.com/apps, turn on **Incoming Webhooks**, add one for the channel and copy its URL.
  - *Teams:* in the channel's menu choose **Workflows** and the template that posts to a channel when a webhook request is received, and copy its URL. The older "Incoming Webhook" connectors use another address; create a workflow instead.
  - The URL works like a password (whoever has it can post), so it is stored encrypted and never shown again. If it leaks, delete the webhook in Slack or Teams and save a new one. It must be a public `https` address.
- **Delivery:** alerts follow the audit log. The first is sent within about 10 seconds; what follows within two minutes arrives together in one message (15 minutes after one about lockouts alone if only more lockouts follow, because anyone can cause those; they are also listed last). Emergency events never wait. Each channel is independent: if the mail server or a webhook is down, its alerts wait and are retried (up to every 15 minutes), recorded once as `alerts.delivery_failing`, while the others go out. Settings shows the last error; `dnb_emails_total` and `dnb_chat_messages_total` with `result="failure"` count failures. Teams confirms only that it received a message, so check the channel after the first test.
- **See it work** without a mail server: [Notifications demo](demo-walkthrough.md#notifications).
- **Do not rely on these alerts alone:** if DNB itself is down it cannot send anything. Use the Prometheus alerts for that, and stream the audit log to a SIEM.

## Change the encryption key

The master key (`DNB_ENCRYPTION_KEY`) protects a separate key per organization, which protects the stored secrets. Changing it only re-wraps those keys, so it is quick and nobody notices.

**Key in the environment:**

1. Create a new key: `openssl rand -base64 32`. Put it in your password manager.
2. Set it as `DNB_ENCRYPTION_KEY` and the old one as `DNB_ENCRYPTION_KEYS_PREVIOUS`. On one server the second goes into [`docker-compose.override.yml`](configuration.md#where-to-set-it).
3. Start with the new settings: `docker compose up -d` (`restart` would keep the old ones), or on Kubernetes `kubectl -n do-not-believe rollout restart deploy/dnb-api`. First note the present key's name: the `kek_id` in the second command below.
4. Re-wrap, and look at the result. With the [operator token](multiple-organizations.md#turn-on-the-operator-api):

   ```bash
   curl -X POST -H "$AUTH" $URL/platform/v1/keys/rotate-kek
   curl -H "$AUTH" $URL/platform/v1/keys
   ```

   Every data key that isn't `destroyed` must show another `kek_id` than before.
5. Remove `DNB_ENCRYPTION_KEYS_PREVIOUS`, and start again as in step 3.

Keep the old key as long as you keep backups from that time.

**Key in HashiCorp Vault:** `vault write -f transit/keys/<name>/rotate`, then step 4. DNB's Vault policy needs `update` on `transit/encrypt/<name>` and `transit/decrypt/<name>`, and `read` on `transit/keys/<name>`.

**The key of one organization:** **Settings → Data encryption → Rotate key**.

## Send the audit log to your log system

**On Kubernetes** the API may only reach port 443 (and the database, DNS and mail). For a destination on another port, such as Splunk's usual 8088, open it with the Helm value `networkPolicy.extraEgress`.

**Audit log → Stream to your SIEM** (to a public https address; JSON, NDJSON or Splunk HEC; HMAC-signed with `X-DNB-Signature = v1=HMAC_SHA256(secret, "<X-DNB-Timestamp>.<body>")`; ordered and at-least-once, so deduplicate on `id` or `seq`). Hourly `audit.anchor` events let you later run **Verify against an anchor from your SIEM**.

## Audit log retention

The log is kept forever until you archive it. The database stores it by month.

On one server:

```bash
sudo install -d -o 10001 /secure/archive        # the user that DNB's container runs as
# archive and remove everything older than 13 months
docker compose run --rm --no-deps -v /secure/archive:/archive api node apps/api/src/db/audit-cli.ts retain --months 13 --archive-dir /archive
# prove later that an archive is unchanged
docker compose run --rm --no-deps -v /secure/archive:/archive api node apps/api/src/db/audit-cli.ts verify-archive /archive/<file>
```

Elsewhere, run the same `node …` commands in the API image, or `npm run audit -- …` from a copy of the release, with `DATABASE_URL` of the database's owner.

It refuses if your log system hasn't received everything yet, or if the log's chain is broken. Copy the archives to storage that can't be overwritten.

## Diagnostics
One command collects what support needs, also when the API does not start. Nothing is changed and nothing is sent.

**Single server:** in the folder of your installation (with `docker-compose.yml` and `.env`):

```bash
./diagnostics.sh        # writes dnb-diagnostics-<time>.tar.gz and prints the problems it found
```

| File | Contents |
|---|---|
| `report.txt` | The problems and warnings first; then version, settings, API health, certificate of the public address, database (reachable, size, connections, clock, schema, tenant isolation), whether the encryption key fits the data, connectors and their versions, backups, and the last error of the mail server, alerts, audit streams and identity providers |
| `server.txt`, `containers.txt` | Operating system, disk, memory, clock, Docker; state, restarts and images of the containers |
| `logs/` | The last 2000 lines of each service (`LINES_PER_LOG=5000 ./diagnostics.sh` for more) |

**What is removed**, before anything is written to disk: every secret in `.env`, and anything that looks like a password, token, key, sign-in link or query string. The part of an email address before the @ and public IP addresses are replaced by stand-ins, the same one throughout a bundle, so events can still be matched. **What stays:** hostnames, names of apps, connectors and groups where they occur in logs, and private IP addresses. Look through the file before you send it. Logs that cannot be cleaned are left out.

**Kubernetes:** the same report, and cleaned logs, per command:

```bash
kubectl -n do-not-believe exec deploy/dnb-api -- node apps/api/src/db/diagnose-cli.ts report > report.txt
kubectl -n do-not-believe logs -l app.kubernetes.io/name=dnb-api --prefix --tail=2000 | kubectl -n do-not-believe exec -i deploy/dnb-api -- node apps/api/src/db/diagnose-cli.ts scrub > api.log
```

This needs one running API pod. If none starts, send `kubectl -n do-not-believe get pods,events` and read the pod's log for secrets and names before you share it.

## Health endpoints

| Endpoint | Use |
|---|---|
| `GET /healthz` | Liveness: the process is up. |
| `GET /readyz` | Readiness: the database is reachable and has its schema. Returns 503 otherwise. A server applies its database schema before it answers anything, and stops if one fails, so a *new* server that is ready is up to date. During an upgrade on Kubernetes the old pods may be the ones answering: check `kubectl rollout status` too. |
| `GET /metrics` | Prometheus exposition. Set `DNB_METRICS_TOKEN` and configure Prometheus with `authorization: { credentials: … }`; without a token only private source IPs are answered. On a single server the gateway also blocks it from outside: scrape `http://api:8080/metrics` from a container on the `dnb_backend` network. On Kubernetes the token is the only barrier, so treat it as a secret. |

## Metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `dnb_access_requests_total` | counter | outcome, sensitivity | Every enforced access decision |
| `dnb_access_denies_total` | counter | code | Denials and challenges by reason code |
| `dnb_policy_evaluation_duration_seconds` | histogram | | PDP latency (typically < 1 ms) |
| `dnb_access_sessions_active` | gauge | | Live application sessions |
| `dnb_connectors` | gauge | status | Connectors by `pending/healthy/degraded/offline` |
| `dnb_connector_groups_down` | gauge | | Groups with published apps and no working connector |
| `dnb_tunnel_requests_total` | counter | result | Proxied requests: `ok/upstream_error/timeout/error` |
| `dnb_auth_logins_total` / `dnb_auth_failed_logins_total` | counter | method / reason | Sign-ins |
| `dnb_device_posture_failures_total` | counter | check | Failed posture checks |
| `dnb_http_request_duration_seconds` | histogram | method, route, status | API latency |
| `dnb_http_errors_total` | counter | route | 5xx responses |
| `dnb_audit_events_total` | counter | action, result | Audit throughput |
| `dnb_audit_sink_deliveries_total` | counter | result | Audit batches delivered to SIEM destinations |
| `dnb_audit_sinks_failing` | gauge | | SIEM destinations whose last delivery failed |
| `dnb_emails_total` | counter | kind, result | Emails handed to the mail server (test, invite, alert, report, account: codes, reset notices, access requests) |
| `dnb_chat_messages_total` | counter | kind, result | Alerts posted to Slack and Teams |
| `dnb_database_up` | gauge | | 1 if this replica reached PostgreSQL at the last scrape (3 s timeout) |
| `dnb_break_glass_sign_ins_total` | counter | result | Emergency (break-glass) sign-in attempts |
| `dnb_known_vulnerabilities` | gauge | — | Advisories in the release file that apply to the running version |
| `dnb_build_info` | gauge | version | Always 1; which version each replica runs |
| `dnb_emergency_mode_apps` | gauge | | Apps currently in emergency mode |
| `dnb_emergency_access_total` | counter | via | App access granted under emergency mode (`relaxed_device`, `break_glass`) |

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
- API 5xx > 2% (proxied apps excluded: their errors are theirs)
- API p95 > 500 ms (proxied apps excluded)
- posture failures rising
- API down, database unreachable (see the [outage runbook](outage.md#outage-runbook))
- emergency (break-glass) sign-in, repeated failed emergency sign-ins
- an app in emergency mode
- audit streaming failing
- backups missing or failed
- a known vulnerability in the running version

## Logs
Structured JSON (pino) on stdout, one line per event. Every line has `time`, `level`, `reqId`, and `trace_id` when inside a request. Cookies, `Authorization` and CSRF headers are redacted; audit payload keys that look like secrets are masked.

```json
{"level":"info","time":"2026-11-24T10:00:00.000Z","reqId":"6f1…","trace_id":"4bf9…","req":{"method":"POST","url":"/api/portal/apps/app_gitlab/access"},"msg":"incoming request"}
```

Correlate across systems with:
- `x-request-id`: accepted from the client if well-formed, always returned, stored in audit events
- `traceparent`: W3C, propagated and returned

## Many bots at once

DNB limits what each address, account, agent and organization can do, and a crowd of bots doesn't get in. It can't stop the traffic itself: thousands of requests a second still need processor time just to be refused. In our test, 1,000 bots on a server with 2 CPUs (which also ran the bots) made pages take 5 to 10 seconds; with 200 bots a sign-in took 0.3 seconds.

- **Before it happens:** put a service that filters floods in front (your cloud provider's, or a CDN with a firewall), and set `TRUST_PROXY` to match. Use passkeys or single sign-on, at least for administrators.
- **While it happens:** `DNBFailedLoginBurst` fires. People who are signed in stay signed in, and their usual browsers go first. Block the sources at the firewall. The source addresses are in the audit log (`auth.login`, result *failure*).
- **If it is your own AI agents:** use the kill switch on the **Agents** page.

## Security hardening checklist (production)
- [ ] `NODE_ENV=production`; the service refuses demo mode, missing secrets or a non-https `PUBLIC_URL`
- [ ] `DNB_ENCRYPTION_KEY` is random, kept in a secret manager or a private `.env`, with a copy elsewhere ([change it](#change-the-encryption-key))
- [ ] Something in front filters floods of requests ([why](#many-bots-at-once))
- [ ] The database user is not a superuser (production refuses to start otherwise)
- [ ] TLS terminated at the gateway with HSTS (console host and `*.<apps domain>`); `TRUST_PROXY=true` only behind a proxy that overwrites `X-Forwarded-For`; `DNB_GEO_HEADER` only if the edge overwrites that header
- [ ] `DNB_APPS_DOMAIN` is a dedicated domain (never the console host or its parent)
- [ ] `/metrics` not exposed publicly (`DNB_METRICS_TOKEN` set; without it the API answers only direct private-network scrapes, never requests relayed by the gateway)
- [ ] Devices managed by MDM have their MDM serial bound by an admin; SCIM tokens bound to their IdP
- [ ] OIDC IdP configured, tested and enabled; every administrator's account linked to it (Portal → Security); password sign-in disabled; IdP enforces phishing-resistant MFA for admins
- [ ] At least two super admins, and two sealed emergency accounts (Settings → Emergency access) stored in different places and tested in the last 90 days
- [ ] Sensitivity guardrails enforced (Settings), and every app classified
- [ ] Two or more connectors per group; connector egress restricted by NetworkPolicy or firewall to the control plane plus app CIDRs
- [ ] Upstream apps verify `X-DNB-Signature`, and app signing secrets are rotated after owner changes
- [ ] At least one SIEM destination streaming (Audit log page) with an alert on `audit.sink_failing`; anchors spot-checked with "Verify against an anchor"
- [ ] Alerts from `prometheus-alerts.yaml` routed to on-call
- [ ] You learn about vulnerable versions: release information imported or fetched ([Updates](#updates))
- [ ] Backups and key backups tested by a restore drill

