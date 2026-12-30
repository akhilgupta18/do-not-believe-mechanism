# Auditor guide

Answer "who could open what, who did, and why?" The *auditor* role sees everything in the console and can change nothing.

![The audit log](../images/audit-log.png)

| Question | Where |
|---|---|
| Who opened an app, or was refused, and why? | **Audit log**, *Access decisions* (`access.`). Open an entry for the full reasoning: groups, device, sign-in, risk, and which rules were checked |
| Who **may** open an app right now? | **Applications → app → Who has access** |
| Who still needs their access, and who said so? | **Access reviews**. **Export CSV** has every question, answer and outcome |
| Who asked for temporary access, who approved it, and when did it end? | **Audit log**, *Access requests* (`access_request.`), or **Access requests** |
| Who from other companies has access, and who vouches for them? | **Guests** |
| What did someone do on a server or in a database? | **Recordings** ([what they contain](ssh-and-databases.md#recordings)). Looking at one, watching one live and ending one are logged |
| What did someone do in a Kubernetes cluster? | **Audit log**, *Kubernetes requests* (`kubernetes.`); terminals in containers under **Recordings** |
| Which CI job or program was it? | **Audit log**, action `agent.token_issued`: the details name the platform and the job |
| An action you don't find in the list? | The list shows kinds of actions in words. Type the name of one, such as `agent.token_issued`, into the search box |
| Who changed a rule or setting? | **Audit log**, actions `policy.`, `admin.`, `settings.`, `security.` (packs), `email.` and `alerts.` |
| Did two people agree to a risky change? | **Approvals → Decided**, or **Audit log**, actions `approval.` |
| Who has administrator rights? | **Users**. [What each role may do](../roles.md) |
| What did AI agents do, and for whom? | **Audit log**, action `agent.request`, or the agent's page |
| Were emergency accounts used? | **Audit log**, action `auth.break_glass` |
| What exactly do the rules say? | **Policies**: every rule is described in plain English |

**Export NDJSON** downloads the log for your own tools. With filters set, it exports every event that matches them, not only the ones loaded on screen.

## Has the log been changed?

Every entry contains a fingerprint of the one before it, so a change or a gap breaks the chain.

1. **Audit log → Verify integrity** checks the whole chain.
2. That can't rule out that someone with full control of the database rewrote the whole chain. For this, DNB sends a checkpoint (*anchor*) to your log system every hour. Take one from there and use **Verify against an anchor from your SIEM**.

The second check needs a log system that was connected at the time: **Audit log → Stream to your SIEM**. After the database was restored from a backup, use an anchor from [before that backup](../operations.md#check-the-audit-log-after-a-restore).

What the operator of the installation did, and refused requests of nobody DNB knows, are in a [separate log](../multiple-organizations.md#what-the-operator-did) that only the super admins of the organization running DNB can open.

## What did someone do inside an app?

The audit log says who opened which app. If your organization has switched it on, **Audit log → Requests** shows every request after that: person, app, path, status and time, for as many days as the page says at the bottom. **Export** gives you the same lines as a file. *Page about people opened* in the audit log shows who looked at other people's data in DNB itself. ([What is logged](administrator.md#log-what-people-do-in-apps))

## How long is it kept?

Forever, until an operator archives old months. An archive can be checked later on its own ([how](../operations.md#audit-log-retention)).

## Common actions

| Starts with | About |
|---|---|
| `auth.` | Signing in and out, second factors, emergency accounts |
| `access.` | Decisions: `access.allowed`, `access.denied`, `access.challenge` |
| `session.`, `tunnel.` | Opened and closed apps, with the amount of data for TCP connections |
| `user.`, `group.`, `policy.`, `app.`, `connector.`, `idp.`, `device.`, `integration.` | Changes to these |
| `access.removed`, `access.confirmed`, `access.restored`, `access_review.` | Access reviews |
| `approval.` | Changes that needed a second administrator |
| `guest.` | Guests: invited, vouched for, ended |
| `auth.unusual_sign_in`, `access.mass_download` | [Unusual activity](administrator.md#unusual-activity) |
| `kubernetes.` | Requests to Kubernetes clusters that DNB signs in to |
| `agent.` | AI agents and services: tokens, requests, grants, changes a person approved, stops |
| `admin.setting_changed`, `alerts.`, `backup.`, `system.` | Settings and the installation |
| `risk.`, `identity_check.`, `passkey.` | Warning signs about accounts, help-desk checks, passkeys added and removed |
| `recording.`, `session.watched` | Who looked at a recording, or watched a session |
| `settings.protection_loosened` | A protection of the organization was made weaker |
| `security.` | Security packs applied, weekly reports |
| `email.`, `scim.`, `audit.` | Mail server, automatic accounts, exports and log destinations |
| `access_request.` | Access for a while |
| `view.`, `request_log.` | Who opened pages about people; the request log |
| `break_glass.` | Emergency accounts made, resealed, deleted |
| `tenant.` | Email domains and encryption keys, and what the operator did to your organization |
