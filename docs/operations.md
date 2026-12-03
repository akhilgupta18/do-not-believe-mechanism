# Operations

For the person who keeps DNB running.

**Something is wrong now?** → [Outage runbook](#outage-runbook) · [Troubleshooting](troubleshooting.md) · `./diagnostics.sh`

| Routine | Emergencies | Monitoring |
|---|---|---|
| [What to do when](#what-to-do-when) | [Outage runbook](#outage-runbook) | [Health checks](#health-endpoints) |
| [Upgrade](#upgrade) and [Updates](#updates) | [Break-glass access](#break-glass-access): single sign-on is down | [Metrics and alerts](#metrics) |
| [Backup and restore](#backup-and-restore) | [Emergency mode](#emergency-mode): device checks fail | [Logs](#logs) and [tracing](#tracing) |
| [Email and alerts](#email-and-alerts) | [Runbooks](#runbooks): connector, refusals, stolen account | [Diagnostics](#diagnostics) for support |
| [Change the encryption key](#change-the-encryption-key) | | [Hardening checklist](#security-hardening-checklist-production) |
| [Audit log retention](#audit-log-retention) | | |

## What to do when

| When | Do |
|---|---|
| Every week | Look at **Overview**: backups, offline connectors, top reasons for refusals |
| Every month | Import the [release information](#updates), if it isn't fetched automatically, and upgrade |
| Every 3 months | Test a restore. Sign in with both emergency accounts, then reseal them. Walk through the outage runbook |
| Someone with access to the server leaves | [Change the encryption key](#change-the-encryption-key), the database passwords and the operator token |

## Upgrade

Read the release notes first: **Settings → Version and updates** shows them. An upgrade changes the database by itself, and only adds to it. So you can go back to the version you came from. Every release is tested both ways together with the one before it.

### Upgrade one server

1. **Back up:** `docker compose run --rm backup backup`. Note the name it prints.
2. Compare your `docker-compose.yml`, `Caddyfile` and `diagnostics.sh` with those of the new release, and replace them if they changed. Add new settings from `.env.example` to your `.env`.
3. Set `DNB_VERSION` in `.env`, then:

   ```bash
   docker compose pull && docker compose up -d
   ```

   If the `Caddyfile` changed, also run `docker compose restart caddy`.
4. [Check](#check-after-an-upgrade-or-restore).
5. Upgrade the [connectors](guides/connectors.md#upgrade). There is no hurry: older ones keep working.

**Go back:** set the previous `DNB_VERSION` and run `docker compose up -d api`. Nothing is lost.

**Undo everything**, only if the new database itself is the problem. This loses all changes since the backup:

```bash
docker compose stop api            # on the server, after setting the previous DNB_VERSION in .env
```

Restore the backup from step 1 as in [Restore](#restore-one-server), step 2, with its name instead of `latest`. Then run `docker compose up -d api`.

### Upgrade Kubernetes

1. Take a backup or note the time for your database's point-in-time recovery.
2. Get the charts of the new release and run `helm upgrade` as you did when installing. Replicas are replaced one after the other; people keep working.
3. [Check](#check-after-an-upgrade-or-restore).

**Go back:** `helm -n do-not-believe rollback dnb`.

To run the database changes separately, for example in a maintenance window, run `node apps/api/src/db/cli.ts migrate` in the new API image with the same environment.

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
- **Automatically, twice a day:** the operator sets `UPDATE_URL` in `.env` (Helm: `updateUrl`) to the https address of the file, for example `https://github.com/akhilgupta18/do-not-believe-mechanism/releases/latest/download/dnb-releases.json` once the releases are public, or a copy on an internal server. The request carries nothing about your installation. Without this setting DNB contacts nothing.

| What it finds | Where you see it |
|---|---|
| A known vulnerability in the running version | Overview (super admins) and Settings; an alert by email, Slack or Teams (*Vulnerabilities*), once per advisory; audit event `system.vulnerable_version`; `dnb_known_vulnerabilities` and the `DNBKnownVulnerability` alert; the diagnostics report |
| A version that gets no fixes any more | Overview and Settings |
| A newer version, or older connectors | Settings only |

`dnb_build_info{version="…"}` shows which version each replica runs. How to upgrade and go back: [Upgrade](#upgrade).

## Backup and restore
State lives entirely in PostgreSQL, plus secrets in your secret manager.

### Built-in backups (`dnb-backup`)
The single-server stack runs a `backup` service (Helm: `backup.enabled`, a CronJob). Every day at `BACKUP_SCHEDULE_UTC` (and at start-up when the last good backup is over 24 hours old) it takes a `pg_dump -Fc`, checks that the archive is readable, encrypts it with [age](https://age-encryption.org) and writes it to the `backups` volume and, if configured, an S3-compatible bucket. It keeps the newest backup of each of the last 7 days plus one per week for 4 weeks (`BACKUP_KEEP_DAILY`, `BACKUP_KEEP_WEEKLY`).

- **Encryption:** backups are encrypted to an age **public** key. The server can write backups but cannot read them, so a stolen backup or bucket does not expose the database. The **private** key is needed only to restore: keep it offline (password manager, safe), never on the server. Losing it makes every backup unreadable.
- **Set up:** `docker compose run --rm backup keygen` prints a key pair (generated in memory; nothing is written to the server). Put the public key in `.env` as `BACKUP_AGE_RECIPIENTS` (several keys, comma separated, let more than one person restore), store the private key, then `docker compose up -d`. Check with `docker compose run --rm backup check`, and take a first backup with `docker compose run --rm backup backup`.
- **Off-site:** set `BACKUP_S3_BUCKET` (plus `BACKUP_S3_ENDPOINT` for anything but AWS) and an access key that can only write and delete in that bucket. Without a bucket, the backups are on the same disk as the database: copy the `backups` volume elsewhere.
- **Monitoring:** each run is recorded. The console overview warns super admins when no backup has succeeded in `BACKUP_MAX_AGE_HOURS` (default 26) or the last one failed. `/metrics` exports `dnb_backup_last_success_timestamp_seconds` and `dnb_backup_last_run_ok`, and the alerts `DNBBackupMissing` and `DNBBackupFailed` are in `infra/observability/prometheus-alerts.yaml`. When a backup fails, `docker compose logs backup` says why.
- **List:** `docker compose run --rm backup list`.
- **What is not in the backup:** `DNB_ENCRYPTION_KEY` (keep a copy, separately) and, on the single server, the `caddy_data` volume (certificates are re-issued automatically if lost).

#### Restore one server

1. On the server: `docker compose stop api`. The restore refuses while the API is connected.
2. **From your own computer**, where the file with the private key is. This way the key is never stored on the server:

   ```bash
   ssh you@server 'cd dnb/infra/single-server && docker compose run --rm -T backup restore latest --yes' < private-key.txt
   ```

   You can name a backup from `list` instead of `latest`. If the server was rebuilt, `latest` also finds backups that exist only in the bucket. The restore decrypts the backup, checks it, restores it into a separate database (`dnb_restoring`) and only then swaps it in, so a restore that fails leaves the current database untouched. It needs free disk space for both databases while it runs. Roles are recreated if the PostgreSQL server is new.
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
- **Restore drill:** perform a test restore quarterly into a staging environment and run [these checks](#check-after-an-upgrade-or-restore).

## Email and alerts
Each organization sends through its own mail server. Without one, nothing is emailed and the console shows invitation links to copy.

- **Set up:** Settings → Email, as a super admin: server, encryption, username and password, and a sender address the server may send from. **Send test email** goes to you.
- **Use an app password or a send-only account, never a person's own mailbox password.** DNB has to present the password to the mail server, so it is stored encrypted (AES-256-GCM with the organization's key), not hashed: someone with both the database and the master key could read it. Either can be revoked without affecting anyone's own sign-in. Prefer a send-only account: with some providers an app password can also read the mailbox.
- **Not supported:** Microsoft 365 and Google accounts that only allow OAuth sign-in. Use an SMTP relay, an app password or a mail service such as Amazon SES.
- **Rules:** the certificate is always verified (internal CA: `NODE_EXTRA_CA_CERTS`). Ports 25, 465, 587 and 2525. A server on an internal address must first be allowed by the operator with `DNB_SMTP_ALLOWED_HOSTS` (single server: `SMTP_ALLOWED_HOSTS` in `.env`; Helm: `smtpAllowedHosts`); only such a relay may be used without encryption, and never with a password. Changing the server or username needs the password again.
- **Invitations** are emailed when you invite someone. The link is also shown once, in case the email does not arrive. **Invite again** on the user's page sends a new link; the old one stops working.
- **Alerts** start as soon as email is set up: emergency accounts and emergency mode, locked accounts (`user.locked`), suspended AI agents, many agents misbehaving together, use of the kill switch, connectors going offline and coming back, failed, overdue or recovered backups (where backups are monitored), and policy requests waiting for approval. They go to all active super admins and security admins; add other addresses or turn kinds off under Settings → Alerts by email.
- **Slack and Teams:** Settings → Alerts in Slack and Teams → **Add channel**, then **Send test**. Works with or without email, up to 10 channels, each with its own kinds of alert.
  - *Slack:* create an app at api.slack.com/apps, turn on **Incoming Webhooks**, add one for the channel and copy its URL.
  - *Teams:* in the channel's menu choose **Workflows** and the template that posts to a channel when a webhook request is received, and copy its URL. The older "Incoming Webhook" connectors use another address; create a workflow instead.
  - The URL works like a password (whoever has it can post), so it is stored encrypted and never shown again. If it leaks, delete the webhook in Slack or Teams and save a new one. It must be a public `https` address.
- **Delivery:** alerts follow the audit log. The first is sent within about 10 seconds; what follows within two minutes arrives together in one message (15 minutes after one about lockouts alone, because anyone can cause those). Emergency events never wait. Each channel is independent: if the mail server or a webhook is down, its alerts wait and are retried (up to every 15 minutes), recorded once as `alerts.delivery_failing`, while the others go out. Settings shows the last error; `dnb_emails_total` and `dnb_chat_messages_total` with `result="failure"` count failures. Teams confirms only that it received a message, so check the channel after the first test.
- **See it work** without a mail server: [Notifications demo](demo-walkthrough.md#notifications).
- **Do not rely on these alerts alone:** if DNB itself is down it cannot send anything. Use the Prometheus alerts for that, and stream the audit log to a SIEM.

## Change the encryption key

The master key (`DNB_ENCRYPTION_KEY`) protects a separate key per organization, which protects the stored secrets. Changing it only re-wraps those keys, so it is quick and nobody notices.

**Key in the environment:**

1. Create a new key: `openssl rand -base64 32`. Put it in your password manager.
2. Set it as `DNB_ENCRYPTION_KEY` and the old one as `DNB_ENCRYPTION_KEYS_PREVIOUS`. On one server the second goes into [`docker-compose.override.yml`](configuration.md#where-to-set-it).
3. Restart.
4. Re-wrap, and look at the result. With the [operator token](multiple-organizations.md#turn-on-the-operator-api):

   ```bash
   curl -X POST -H "$AUTH" $URL/platform/v1/keys/rotate-kek
   curl -H "$AUTH" $URL/platform/v1/keys
   ```

   Every data key must show the new `kek_id`, and `legacyV1Secrets` must be 0.
5. Remove `DNB_ENCRYPTION_KEYS_PREVIOUS` and restart.

Keep the old key as long as you keep backups from that time.

**Key in HashiCorp Vault:** `vault write -f transit/keys/<name>/rotate`, then step 4. DNB's Vault policy needs `update` on `transit/encrypt/<name>` and `transit/decrypt/<name>`, and `read` on `transit/keys/<name>`.

**The key of one organization:** **Settings → Data encryption → Rotate key**.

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

## Outage runbook
DNB is in the path of every app it publishes: browsers and `dnb connect` tunnels reach apps *through* the API and the connectors. When DNB is down, nobody reaches those apps through it, admins included. This section is the plan for that. Print it and keep a copy outside DNB (see [Prepare now](#prepare-now-before-an-outage)).

### First five minutes: what is down?
From a machine outside the affected network:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://access.example.com/healthz   # the API process (through the proxy)
curl -sS https://access.example.com/readyz                                     # the API can use the database
```

| What you see | Most likely | Go to |
|---|---|---|
| `healthz` times out, connection refused, or 502/503/504 | Proxy (Caddy / ingress), the API, or the server itself | [A. API or proxy down](#a-api-or-proxy-down) |
| `healthz` is 200, `readyz` is 503 `not_ready` | PostgreSQL unreachable, or disk full | [B. Database down](#b-database-down) |
| Both OK; one or more apps show "currently unavailable" | No healthy connector for those apps | [Connector offline](#connector-offline) |
| Both OK; people are denied with device posture or "managed device" reasons they didn't have yesterday | EDR or MDM down or misreporting | [Emergency mode](#emergency-mode) |
| Both OK; nobody can sign in, SSO errors | Identity provider down | [Break-glass access](#break-glass-access), then [Emergency mode](#emergency-mode) |
| Nothing answers, including SSH to the server | Server or its network is gone | [C. Server lost](#c-server-lost) |

Alerts that point here: `DNBApiDown` (expects the API scraped as job `dnb-api`; with pod-annotation discovery, change the job name in the rule), `DNBDatabaseDown` (from `dnb_database_up`), `DNBConnectorGroupDown`, `DNBApiErrors`.

### What stops working, and when

| Failure | Sign-in | Open apps / app pages | Running tunnels (`dnb connect`) |
|---|---|---|---|
| API or proxy down | Fails | Fail at once | Drop at once; the client must reconnect later |
| Database down | Fails | Fail within about 15 s (the authorization cache, `DNB_AUTH_CACHE_SECONDS`) | Close after 3 failed re-checks, about 90 s (`DNB_REVERIFY_SECONDS` × 3) |
| All connectors of a group down | Works | Those apps fail (`CONNECTOR_UNAVAILABLE`); others work | Those tunnels drop |
| Identity provider down | Fails for SSO users; break-glass works | Existing sessions keep working until they expire (12 h, `SESSION_TTL_MINUTES`, or 60 min idle) | Keep working |
| EDR / MDM down | Works | Posture-gated apps deny | Close at the next re-check if posture now fails |

DNB fails closed: when it cannot check, it denies. There is no "open everything" switch, by design.

### A. API or proxy down
**Single server** (`cd dnb/infra/single-server`):
1. `docker compose ps`: which of `postgres`, `api`, `caddy` is not running or restarting?
2. `docker compose logs --tail 100 api` and `... caddy`. Common causes:
   - **The API exits at start.** The log names the reason: an unreachable database (go to B), a missing or wrong `DNB_ENCRYPTION_KEY` (restore `.env` from your offline copy; a *different* key cannot decrypt stored secrets), or a failed migration after an upgrade (roll back: set the previous `DNB_VERSION` in `.env`, `docker compose up -d`).
   - **Disk full:** `df -h`, then `docker system prune` (old images) and check `docker compose exec postgres du -sh /var/lib/postgresql/data`.
   - **Certificates:** Caddy logs `on-demand` or ACME errors. It asks the API before issuing (`/tls/ask`), so if the API is down, *new* app hostnames can't get certificates, but existing ones keep working. Check that ports 80 and 443 are open and DNS still points at the server.
3. `docker compose up -d` brings stopped services back. `docker compose restart api` if it is up but unresponsive.
4. Still down after 30 minutes, and the cause is not obvious? Rebuild on a new server from backup ([C](#c-server-lost)) while you keep investigating.

**Kubernetes:**
1. `kubectl -n do-not-believe get pods,ingress` and `kubectl -n do-not-believe describe pod <api pod>` (CrashLoopBackOff? Pending? OOMKilled?).
2. `kubectl -n do-not-believe logs deploy/dnb-api --previous` for the reason it exited (same causes as above).
3. Bad release: `helm -n do-not-believe rollback dnb`. Migrations are additive, so the previous version runs on the newer schema.
4. Ingress: check the ingress controller's pods and logs, the wildcard certificate secret (`dnb-tls`) expiry, and the load balancer.

### B. Database down
1. **Single server:** `docker compose logs --tail 100 postgres`. Disk full is the most common cause (`df -h`); free space, then `docker compose restart postgres api`.
2. **Managed PostgreSQL:** check the provider's status page and the instance's events; trigger a failover to the standby if one exists.
3. **Data is damaged or gone:** restore the latest backup ([Backup and restore](#backup-and-restore)). With the built-in daily backups you lose up to a day of changes (users, policies, audit events since the last backup); with PITR, minutes. Then run the smoke checks in [After an upgrade or restore](#check-after-an-upgrade-or-restore).

### C. Server lost
Rebuild on a new server. It takes about as long as the install plus a restore, so practise it (`make backup-drill` covers the restore part).
1. New server, Docker, the same `DNB_VERSION`, and `.env` from your offline copy: **the same `DNB_ENCRYPTION_KEY`**, or stored secrets (identity provider credentials, app signing secrets) cannot be decrypted.
2. `docker compose up -d postgres`, then restore from the bucket as in [Restore](#restore-one-server), step 2 (`latest` finds backups that exist only in the bucket).
3. `docker compose up -d`, point DNS (`access.example.com`, `*.apps.example.com`) at the new server, and run [these checks](#check-after-an-upgrade-or-restore).
4. Connectors reconnect on their own (they retry with backoff); their credentials are in the restored database. Device agents and users need nothing.

### Prepare now (before an outage)
- **Out-of-band admin access.** Don't put the access path to DNB's own server, its database, or your DNS behind DNB. Keep a separate way in: the cloud provider's console or serial console, AWS SSM / Azure Bastion / GCP IAP, or a small WireGuard VPN with hardware-key MFA. Limit it to two or three people, log it, and test it every quarter.
- **The same for critical systems.** For each app you would need during a DNB outage (production databases, the hypervisor, the firewall), write down how admins reach it without DNB, and test it.
- **Keep offline, outside DNB, in two places:** this runbook, `.env` (with `DNB_ENCRYPTION_KEY`), the backup private key, the break-glass envelopes, the DNS registrar and cloud account recovery details, and the names and phone numbers of who decides what.
- **Monitoring from outside.** Run Prometheus/Alertmanager (or an external uptime check on `/healthz` and `/readyz`) somewhere that doesn't fail together with DNB, and page through a channel that doesn't need DNB.
- **Test:** quarterly, a restore drill (`make backup-drill`, or a restore into staging) and a 30-minute tabletop walk through A–C.

### High availability
A single server has no high availability: its recovery time is the time to fix or rebuild it. To remove single points of failure:

| Part | Recommendation |
|---|---|
| API | Kubernetes, 2 or more replicas (chart default), spread across nodes or zones; the chart includes a PodDisruptionBudget |
| Database | Managed PostgreSQL with a standby and automatic failover, plus point-in-time recovery (RPO minutes); keep the built-in encrypted backups as a provider-independent copy |
| Connectors | 2 or more per group, on different hosts (ideally different hypervisors or zones) |
| Ingress and DNS | A load balancer across zones; DNS TTL of 5 minutes or less so a rebuild can be pointed at quickly |
| Monitoring | Outside the cluster that runs DNB |

### After the outage
1. End any [emergency mode](#emergency-mode) still on, and check its audit trail (`details.emergency`).
2. Reseal every break-glass account that was used.
3. Audit log → **Verify integrity**; check that SIEM delivery caught up (Audit page) and backups resumed (`DNBBackupMissing` clears).
4. Write down what happened, how long each step took, and what to change in this runbook.

## Break-glass access
*Break glass* means: for emergencies only, and everyone notices. These are sealed emergency admin accounts for when single sign-on is down (identity provider outage, broken SSO configuration, expired IdP certificate). They work even when password sign-in is turned off.

- **Set up (do it now, not during an outage):** Settings → Emergency access → **New emergency account**, as a super admin who signed in with MFA in the last 30 minutes. Up to two accounts. The organization, account ID (`bg-…`), a generated password and an authenticator secret (QR code) are shown **once**. Print or write them down, add the authenticator to a dedicated phone or hardware token kept with the envelope (or keep the secret with the password), seal the envelope, and store the two accounts in different places (e.g. the office safe and a director's home safe).
- **Use:** on the sign-in page, **Emergency sign-in** (`/login/emergency`). The session is a full super-admin session for 60 minutes; sign in again if the outage lasts longer.
- **What happens on every use:** a critical audit event `auth.break_glass` (also streamed to your SIEM), a critical risk signal, the `dnb_break_glass_sign_ins_total` metric and the `DNBBreakGlassUsed` alert, and a red banner on every admin's console with **End it now**. Failed attempts are audited too. Five wrong codes after the right password lock the account for 15 minutes and raise a high risk signal; wrong passwords never lock it, so nobody can keep you out during an outage (`DNBBreakGlassAttempts` fires after three).
- **Limits:** emergency accounts never sign in through the normal page, passkeys or SSO, and are not listed under Users or visible to SCIM. An emergency session cannot create, reseal or delete emergency accounts, or change its own authenticator or passkeys, the mail server or the alerts.
- **After an emergency:** sign in normally and **Reseal** the account (new credentials; the opened envelope stops working). Until then, admins see "needs new credentials". Review the audit log for what the emergency session did.
- **Test every 90 days:** sign in with each account, check the alert reached you, then reseal it.
- **An administrator cannot sign in with SSO** ("Administrator accounts are not linked automatically"): sign in with the password and link the account under Portal → Security → Single sign-on. If passwords are already off, sign in with an emergency account, turn password sign-in on in Settings, link the account from a normal sign-in, turn passwords off again and reseal the emergency account.
- **See it work** on your own computer: [Outage demo](demo-walkthrough.md#identity-provider-outage).

## Emergency mode
For when something access decisions depend on is down, per app, for a few hours at a time:

| What is down | Symptom | What emergency mode changes |
|---|---|---|
| EDR, or the device agent's check-ins | `DEVICE_POSTURE_FAILED` spike for people whose devices are fine | Device posture requirements relax to *a device registered with DNB* |
| MDM | `DEVICE_UNMANAGED` / "requires a managed device" | The managed-device requirement relaxes to *a registered device* |
| Identity provider | Nobody can sign in | Break-glass sessions (see above) can open the app; they cannot open any other app |

Everything else still applies: sign-in strength (MFA or security key), entitlement (groups and policies), location, time windows and risk. DNB itself being down is not covered here; see the outage runbook.

- **Set up (ahead of time):** on each critical app's page, **Emergency mode → Eligible for emergency mode**. Super admins only, from a normal sign-in with MFA in the last 30 minutes. Only eligible apps can ever be put in emergency mode (the database enforces it too).
- **Turn on:** app page → **Turn on emergency mode**, with what is down and for how long (30 minutes to 4 hours, the maximum). Security admins and super admins, with a recent MFA sign-in; or an emergency (break-glass) session, when the identity provider is the problem. Turning it on again extends it, up to 4 hours from now.
- **What you see:** a red banner on every admin page listing the apps, who turned it on, why, and until when; audit events `app.emergency_mode_started` / `extended` / `ended` / `expired`; every access that got in *because of* it (a device that would otherwise fail, or a break-glass session) is audited with `details.emergency` (`relaxed_device` or `break_glass`) and counted in `dnb_emergency_access_total`. The `DNBEmergencyModeOn` alert fires while any app is in emergency mode (`dnb_emergency_mode_apps`).
- **Ending:** **End now** on the app page, or it ends by itself at its end time (access decisions stop relaxing at that moment; the sweep then records `app.emergency_mode_expired`). Web sessions are re-checked on every request and tunnels at their next re-check, so access that relied on emergency mode stops with it. Removing eligibility also ends it.
- **Afterwards:** review the audit log for `details.emergency`, and check the devices that got in with relaxed checks once EDR/MDM report again.

## Runbooks

### Connector offline
1. Console → Connectors: check "last heartbeat" and the connector version.
2. On the connector host, run `docker logs dnb-connector` (or `kubectl logs`). Look for `control plane unreachable` (egress/DNS/TLS) or `credential rejected` (the connector then exits with status 3, so the container shows as failing) (revoked; re-enroll with a new token).
3. Check outbound 443 from the host: `curl -sS https://access.example.com/healthz`.
4. Run 2 or more connectors per group so a single failure does not cause an outage.

### Deny spike
1. Overview → "Top denial reasons".
2. `DEVICE_POSTURE_FAILED` spike → check the EDR/MDM rollout (e.g. EDR agent update). If EDR or MDM itself is down, put the critical apps in [emergency mode](#emergency-mode).
3. `NOT_ENTITLED` spike → recent policy change? Audit log, filter `policy.`, then compare with the impact preview.
4. `CONNECTOR_UNAVAILABLE` → see "Connector offline".

### Suspected account compromise
Users → user → **Revoke sessions** (ends portal and app sessions immediately) → raise a `critical` risk signal (blocks all apps through the risk guardrails) → reset credentials at the IdP → review the audit log filtered by actor.

### Audit stream failing
`audit.sink_failing` in the audit log, or `dnb_audit_sink_deliveries_total{result="failure"}` rising, means the destination is down or rejecting requests. The Audit page shows the last error and the number of waiting events. Nothing is lost: the cursor only advances on 2xx, so fix the receiver, then click **Deliver now**.

### Audit integrity alarm
Audit log → **Verify integrity**. If `ok=false`, the response names the first broken event. Preserve the database snapshot, compare it with the exported NDJSON or SIEM copy, and treat it as a security incident.

## Diagnostics
One command collects what support needs, also when the API does not start. Nothing is changed and nothing is sent.

**Single server:** in the folder of your installation (with `docker-compose.yml` and `.env`):

```bash
./diagnostics.sh        # writes dnb-diagnostics-<time>.tar.gz and prints the problems it found
```

| File | Contents |
|---|---|
| `report.txt` | The problems and warnings first; then version, settings, API health, certificate of the public address, database (reachable, size, connections, clock, migrations, tenant isolation), whether the encryption key fits the data, connectors and their versions, backups, and the last error of the mail server, alerts, audit streams and identity providers |
| `server.txt`, `containers.txt` | Operating system, disk, memory, clock, Docker; state, restarts and images of the containers |
| `logs/` | The last 2000 lines of each service (`LINES_PER_LOG=5000 ./diagnostics.sh` for more) |

**What is removed**, before anything is written to disk: every secret in `.env`, and anything that looks like a password, token, key, sign-in link or query string. The part of an email address before the @ and public IP addresses are replaced by stand-ins, the same one throughout a bundle, so events can still be matched. **What stays:** hostnames, names of apps, connectors and groups where they occur in logs, and private IP addresses. Look through the file before you send it. Logs that cannot be cleaned are left out.

**Kubernetes:** the same report, and cleaned logs, per command:

```bash
kubectl -n do-not-believe exec deploy/dnb-api -- node apps/api/src/db/diagnose-cli.ts report > report.txt
kubectl -n do-not-believe logs deploy/dnb-api --tail=2000 | kubectl -n do-not-believe exec -i deploy/dnb-api -- node apps/api/src/db/diagnose-cli.ts scrub > api.log
```

This needs one running API pod. If none starts, send `kubectl -n do-not-believe get pods,events` and read the pod's log for secrets and names before you share it. These two commands have not been tried on a real cluster yet.

## Health endpoints

| Endpoint | Use |
|---|---|
| `GET /healthz` | Liveness: the process is up. |
| `GET /readyz` | Readiness: the database is reachable and migrations are applied. Returns 503 otherwise. |
| `GET /metrics` | Prometheus exposition. Set `DNB_METRICS_TOKEN` and configure Prometheus with `authorization: { credentials: … }`; without a token only private source IPs are answered. Also blocked at the ingress (the Helm chart does). |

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
| `dnb_emails_total` | counter | kind, result | Emails handed to the mail server (test, invite, alert) |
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
- API down, database unreachable (see the [outage runbook](#outage-runbook))
- emergency (break-glass) sign-in, repeated failed emergency sign-ins
- an app in emergency mode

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
- [ ] TLS terminated at the ingress with HSTS (console host and `*.<apps domain>`); `TRUST_PROXY=true` only behind a proxy that overwrites `X-Forwarded-For`; `DNB_GEO_HEADER` only if the edge overwrites that header
- [ ] `DNB_APPS_DOMAIN` is a dedicated domain (never the console host or its parent)
- [ ] `/metrics` not exposed publicly (`DNB_METRICS_TOKEN` set; without it the API answers only direct private-network scrapes, never requests relayed by the ingress)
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

