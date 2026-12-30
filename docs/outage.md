# Emergencies

For the moment when something is wrong. Print this page and keep a copy outside DNB.

| What happened | Go to |
|---|---|
| Nothing works, or people report errors everywhere | [First five minutes](#first-five-minutes-what-is-down) |
| Single sign-on is down, nobody can sign in | [Break-glass access](#break-glass-access) |
| Device checks fail for everyone (device management or endpoint protection is down) | [Emergency mode](#emergency-mode) |
| One network's apps can't be reached | [Connector offline](#connector-offline) |
| Many people are refused | [Deny spike](#deny-spike) |
| An account may be stolen | [Suspected account compromise](#suspected-account-compromise) |

The routine work (upgrades, backups, monitoring) is in [Operations](operations.md).

## Outage runbook
DNB is in the path of every app it publishes: browsers and `dnb connect` tunnels reach apps *through* the API and the connectors. When DNB is down, nobody reaches those apps through it, admins included. This section is the plan for that. Print it and keep a copy outside DNB (see [Prepare now](#prepare-now-before-an-outage)).

### First five minutes: what is down?
From a machine outside the affected network:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' https://access.example.com/healthz   # the part `api` (through the proxy)
curl -sS https://access.example.com/readyz                                     # `api` can use the database
```

Both ask only the part that signs people in. The apps are the work of the other part, `traffic`, which these two say nothing about.

| What you see | Most likely | Go to |
|---|---|---|
| `healthz` times out, connection refused, or 502/503/504 | The gateway, the API, or the server itself | [A. API or proxy down](#a-api-or-proxy-down) |
| `healthz` is 200, `readyz` is 503 `not_ready` | PostgreSQL unreachable, or disk full | [B. Database down](#b-database-down) |
| Both OK; **every** app fails, or all connectors went offline at the same time | The part `traffic` | [A. API or proxy down](#a-api-or-proxy-down) |
| Both OK; some apps show "currently unavailable" | No healthy connector for those apps | [Connector offline](#connector-offline) |
| Both OK; people are denied with device posture or "managed device" reasons they didn't have yesterday | EDR or MDM down or misreporting | [Emergency mode](#emergency-mode) |
| Both OK; nobody can sign in, SSO errors | Identity provider down | [Break-glass access](#break-glass-access), then [Emergency mode](#emergency-mode) |
| Nothing answers, including SSH to the server | Server or its network is gone | [C. Server lost](#c-server-lost) |

Alerts that point here: `DNBApiDown` (expects the two parts scraped as jobs `dnb-api` and `dnb-traffic`; with pod-annotation discovery, change the job name in the rule), `DNBDatabaseDown` (from `dnb_database_up`), `DNBConnectorGroupDown`, `DNBApiErrors`.

### What stops working, and when

| Failure | Sign-in | Open apps / app pages | Running tunnels (`dnb connect`) |
|---|---|---|---|
| `api` part down (sign-in, console) | Fails | Apps that are open go on; no other can be opened | Keep working |
| `traffic` part down | Works | Fail at once | Drop at once; the client must reconnect later |
| Both, or the gateway, down | Fails | Fail at once | Drop at once |
| Database down | Fails | Fail within about 15 s (the authorization cache, `DNB_AUTH_CACHE_SECONDS`) | Close after 3 failed re-checks, about 90 s (`DNB_REVERIFY_SECONDS` × 3) |
| All connectors of a group down | Works | Those apps fail (`CONNECTOR_UNAVAILABLE`); others work | Those tunnels drop |
| Identity provider down | Fails for SSO users; break-glass works | Existing sessions keep working until they expire (12 h, `SESSION_TTL_MINUTES`, or 60 min idle) | Keep working |
| EDR / MDM down | Works | Posture-gated apps deny | Close at the next re-check if posture now fails |

DNB fails closed: when it cannot check, it denies. There is no "open everything" switch, by design.

### A. API or proxy down
**Single server** (`cd dnb/infra/single-server`):
1. `docker compose ps`: which of `postgres`, `api` (sign-in and console), `traffic` (the apps), `gateway` is not running or restarting?
2. `docker compose logs --tail 100 api`, and the same for `traffic` and `gateway`. Common causes:
   - **The API exits at start.** The log names the reason: an unreachable database (go to B), a missing or wrong `DNB_ENCRYPTION_KEY` (restore `.env` from your offline copy; a *different* key cannot decrypt stored secrets), or a database change of an upgrade that failed (go back as in [Upgrade](operations.md#upgrade-one-server)).
   - **Disk full:** `df -h`. While DNB runs, `docker image prune -a` removes every image that no container uses, above all those of earlier versions (without internet access, keep the bundle to load them again). Also check `docker compose exec postgres du -sh /var/lib/postgresql/data`.
   - **Certificates:** the gateway logs `no certificate` with the reason. It asks the API before issuing (`/tls/ask`), so if the API is down, *new* app hostnames can't get certificates, but existing ones keep working. Check that ports 80 and 443 are open and DNS still points at the server.
3. `docker compose up -d` brings stopped services back. `docker compose restart api` (sign-in and console) or `docker compose restart traffic` (the apps) if one is up but unresponsive.
4. Still down after 30 minutes, and the cause is not obvious? Rebuild on a new server from backup ([C](#c-server-lost)) while you keep investigating.

**Kubernetes:**
1. `kubectl -n do-not-believe get pods,gateway,httproute` and `kubectl -n do-not-believe describe pod <api pod>` (CrashLoopBackOff? Pending? OOMKilled?).
2. `kubectl -n do-not-believe logs deploy/dnb-api --previous` (or `deploy/dnb-traffic`) for the reason it exited (same causes as above).
3. Bad release: go back as in [Upgrade Kubernetes](operations.md#upgrade-kubernetes).
4. Gateway: `kubectl -n do-not-believe describe gateway dnb-api` says what is wrong with it; check the pods and logs in `envoy-gateway-system`, the wildcard certificate secret (`dnb-tls`) expiry, and the load balancer.

### B. Database down
1. **Single server:** `docker compose logs --tail 100 postgres`. Disk full is the most common cause (`df -h`); free space, then `docker compose restart postgres api traffic`.
2. **Managed PostgreSQL:** check the provider's status page and the instance's events; trigger a failover to the standby if one exists.
3. **Data is damaged or gone:** restore the latest backup ([Backup and restore](operations.md#backup-and-restore)). With the built-in daily backups you lose up to a day of changes (users, policies, audit events since the last backup); with PITR, minutes. **What you revoked or disabled since that backup is active again: repeat it** (people, devices, connectors, agents, passkeys, SCIM tokens). Then run the smoke checks in [After an upgrade or restore](operations.md#check-after-an-upgrade-or-restore).

### C. Server lost
Rebuild on a new server. It takes about as long as the install plus a restore, so practise it (`make backup-drill` covers the restore part).
1. New server, Docker, and the same version of the files: `git clone --branch v0.1.0 https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb && cd dnb/infra/single-server`. Put `.env` from your offline copy there: **the same `DNB_ENCRYPTION_KEY`**, or stored secrets (identity provider credentials, app signing secrets) cannot be decrypted.
   <br>**You only have the encryption key and the backup private key?** Run `./setup.sh --no-start`. It makes *new* keys: in the `.env` it writes, replace `DNB_ENCRYPTION_KEY` by your old one, and enter the bucket (`BACKUP_S3_…`) with an access key for it. Then go on with step 2, with your old backup private key.
2. `docker compose up -d postgres`, then restore from the bucket as in [Restore](operations.md#restore-one-server), step 2 (`latest` finds backups that exist only in the bucket).
3. `docker compose up -d`, point DNS (`access.example.com`, `*.apps.example.com`) at the new server, and run [these checks](operations.md#check-after-an-upgrade-or-restore).
4. **Repeat what you revoked or disabled since the backup** (people, devices, connectors, agents, passkeys, SCIM tokens): the restore made it active again. A laptop that was stolen yesterday can come in until you do. The audit log at your SIEM, if you have one, shows what is missing.
5. Everybody has to sign in again, because the restore ends all sessions and agent tokens. Connectors reconnect on their own (they retry with backoff), and device agents need nothing: their credentials are in the restored database. Whatever was enrolled after the backup has to be enrolled again.
6. Make a new backup, as in the last step of [Restore](operations.md#restore-one-server).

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
| Gateway and DNS | A load balancer across zones; DNS TTL of 5 minutes or less so a rebuild can be pointed at quickly |
| Monitoring | Outside the cluster that runs DNB |

### After the outage
1. End any [emergency mode](#emergency-mode) still on, and check its audit trail (`details.emergency`).
2. Reseal every break-glass account that was used.
3. Audit log → **Verify integrity**; check that SIEM delivery caught up (Audit page) and backups resumed (`DNBBackupMissing` clears).
4. Write down what happened, how long each step took, and what to change in this runbook.

## Break-glass access
*Break glass* means: for emergencies only, and everyone notices. These are sealed emergency admin accounts for when single sign-on is down (identity provider outage, broken SSO configuration, expired IdP certificate). They work even when password sign-in is turned off.

- **Also now:** make sure that one super admin has a DNB password and an authenticator app or passkey, even if everyone uses single sign-on. An emergency session can't repair a broken provider; that person can.
- **Set up (do it now, not during an outage):** Settings → Emergency access → **New emergency account**, as a super admin who signed in with MFA in the last 30 minutes. Up to two accounts. The organization, account ID (`bg-…`), a generated password and an authenticator secret (QR code) are shown **once**. Print or write them down, add the authenticator to a dedicated phone or hardware token kept with the envelope (or keep the secret with the password), seal the envelope, and store the two accounts in different places (e.g. the office safe and a director's home safe).
- **Use:** on the sign-in page, **Emergency sign-in** (`/login/emergency`). The session is a full super-admin session for 60 minutes; sign in again if the outage lasts longer.
- **What happens on every use:** a critical audit event `auth.break_glass` (also streamed to your SIEM), a critical risk signal, the `dnb_break_glass_sign_ins_total` metric and the `DNBBreakGlassUsed` alert, and a red banner on every administrator's console; super admins can choose **End it now** there. Failed attempts are audited too. Five wrong codes after the right password lock the account for 15 minutes and raise a high risk signal; wrong passwords never lock it, so nobody can keep you out during an outage (`DNBBreakGlassAttempts` fires after three).
- **Limits:** emergency accounts never sign in through the normal page, passkeys or SSO, and are not listed under Users or visible to SCIM. An emergency session cannot create, reseal or delete emergency accounts, or change its own authenticator or passkeys, the mail server or the alerts. Nor can it do what would outlast it or weaken you: add or change an identity provider (only switch one off), invite administrators or change roles, reset anyone's sign-in, enroll connectors, create agent credentials, mark devices as managed, approve access requests, or loosen the organization's protections in Settings (except to turn password sign-in on). **What stays possible, and outlasts it**, because an outage may need it: inviting people without administrator rights, writing and deleting policies, and changing an app, its sensitivity included. Where [a second administrator](roles.md#a-second-administrator-for-risky-changes) is required, an emergency session can't make those changes at all: not delete a policy in use, change one that blocks or limits, or lower an app's sensitivity.
- **The provider's own settings are broken** (an expired certificate, a wrong client secret or address): an emergency session can't repair them, only open the way for someone who can. Sign in with the emergency account and turn on **password sign-in** in Settings. A super admin then signs in with their DNB password and authenticator app or passkey, repairs the provider under **Identity providers**, runs a test login, enables it, and turns passwords off again. If no super admin has a DNB password, use the [operator token](multiple-organizations.md) to let one in.
- **After an emergency:** sign in normally and **Reseal** the account (new credentials; the opened envelope stops working). Until then, admins see "needs new credentials". Review the audit log for what the emergency session did, above all people it invited, policies it made or deleted, and apps it changed: undo what you didn't want.
- **Test every 90 days:** sign in with each account, check the alert reached you, then reseal it.
- **An administrator cannot sign in with SSO** ("Administrator accounts cannot be linked automatically"): sign in with the password and link the account under Portal → Security → Single sign-on. If passwords are already off, sign in with an emergency account, turn password sign-in on in Settings, link the account from a normal sign-in, turn passwords off again and reseal the emergency account.
- **See it work** on your own computer: [Outage demo](demo-walkthrough.md#identity-provider-outage).

## Emergency mode
For when something access decisions depend on is down, per app, for a few hours at a time:

| What is down | Symptom | What emergency mode changes |
|---|---|---|
| EDR, or the device agent's check-ins | `DEVICE_POSTURE_FAILED` spike for people whose devices are fine | Device posture requirements relax to *a device registered with DNB* |
| MDM | `DEVICE_UNMANAGED` / "This app requires a device managed by your organization." | The managed-device requirement relaxes to *a registered device* |
| Identity provider | Nobody can sign in | Break-glass sessions (see above) can open the app; they cannot open any other app |

For ordinary people everything else still applies: sign-in strength (MFA or security key), entitlement (groups and policies), location, time windows and risk. An emergency account opens an app in emergency mode with its password and code alone, without a policy, a device or a passkey; only deny policies still stop it. DNB itself being down is not covered here; see the outage runbook.

- **Set up (ahead of time):** on each critical app's page, **Emergency mode → Eligible for emergency mode**. Super admins only, from a normal sign-in with MFA in the last 30 minutes. Only eligible apps can ever be put in emergency mode (the database enforces it too).
- **Turn on:** app page → **Turn on emergency mode**, with what is down and for how long (15 minutes to 4 hours, the maximum; the console offers 30 minutes and more). Security admins and super admins, with a recent MFA sign-in; or an emergency (break-glass) session, when the identity provider is the problem. Turning it on again extends it, up to 4 hours from now.
- **What you see:** a red banner on every admin page listing the apps, who turned it on, why, and until when; audit events `app.emergency_mode_started` / `extended` / `ended` / `expired`; every access that got in *because of* it (a device that would otherwise fail, or a break-glass session) is audited with `details.emergency` (`relaxed_device` or `break_glass`) and counted in `dnb_emergency_access_total`. The `DNBEmergencyModeOn` alert fires while any app is in emergency mode (`dnb_emergency_mode_apps`).
- **Ending:** **End now** on the app page, or it ends by itself at its end time (access decisions stop relaxing at that moment; the sweep then records `app.emergency_mode_expired`). Web sessions are re-checked on every request and tunnels at their next re-check, so access that relied on emergency mode stops with it. Removing eligibility also ends it.
- **Afterwards:** review the audit log for `details.emergency`, and check the devices that got in with relaxed checks once EDR/MDM report again.

## Runbooks

### Connector offline
All of them at the same moment? Then it is probably not the connectors but DNB's part `traffic`, which they speak to: go to [A](#a-api-or-proxy-down).
1. Console → Connectors: check "last heartbeat" and the connector version.
2. On the connector host, run `docker logs dnb-connector-<group>` (the name is in the command you started it with; or `docker compose logs`, or `kubectl logs`). Look for `control plane unreachable` (egress/DNS/TLS) or `credential rejected` (it was revoked or deleted, or the organization is suspended; the connector exits with status 3, so the container keeps restarting). If it was revoked, remove the container **and its volume**, then enroll it with a new token.
3. Check outbound 443 from the host: `curl -sS https://access.example.com/healthz`.
4. Run 2 or more connectors per group so a single failure does not cause an outage.

### Deny spike
1. Overview → "Top denial reasons".
2. `DEVICE_POSTURE_FAILED` spike → check the EDR/MDM rollout (e.g. EDR agent update). If EDR or MDM itself is down, put the critical apps in [emergency mode](#emergency-mode).
3. `NOT_ENTITLED` spike → recent policy change? Audit log, filter `policy.`, then compare with the impact preview.
4. `CONNECTOR_UNAVAILABLE` → see "Connector offline".

### Suspected account compromise
1. **Users → the person → Disable.** This signs them out everywhere, closes their apps and blocks every new sign-in at once. (A `critical` risk signal is not enough: it closes only high and critical apps.)
2. **Take away what the attacker may have.** At your identity provider: a new password, and its sessions ended. For an account of DNB's own: **Reset password** and **Reset authenticator**, while it is still disabled. Each asks you to [check that it is really them](guides/administrator.md#check-its-really-them-before-a-reset), and the old password stops working at once. The two links work for 24 hours, and only after step 5.
3. **Look at what was added:** on the person's page, unknown passkeys (**Revoke**) and computers (open one, then **Revoke device**); what they lent to AI agents (**Agents** → each agent → **Delegations**). Loans go on working after **Revoke sessions**, so end them there. Disabling the person stops them, too.
   Was it an administrator? Also look under **Approvals** for changes they asked for (**Refuse**), and under **Guests** for people they invited or vouch for. Disabling them ends the access of guests they vouch for.
4. **Audit log**, filtered by the person: what was opened, from where, and since when.
5. **Enable** the account and give the person the two links: first the new password, then the authenticator. For single sign-on, enable it once your identity provider has given them a new sign-in. High and critical apps stay closed for the [waiting period](guides/administrator.md#check-its-really-them-before-a-reset) after the reset; **End now** on the person's page opens them earlier.

### Audit stream failing
`audit.sink_failing` in the audit log, or `dnb_audit_sinks_failing` above 0 (alert `DNBAuditStreamFailing`), means a destination is down or rejecting requests. The Audit page shows the last error and the number of waiting events. Nothing is lost: the cursor only advances on 2xx, so fix the receiver, then click **Deliver now**.

### Audit integrity alarm
Audit log → **Verify integrity**. If `ok=false`, the response names the first broken event. Preserve the database snapshot, compare it with the exported NDJSON or SIEM copy, and treat it as a security incident.
