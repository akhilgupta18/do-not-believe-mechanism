# Troubleshooting

**First, for anything on the server:** in the folder of your installation, run

```bash
./diagnostics.sh
```

It names the problems it finds, also when DNB doesn't start, and makes one file you can send to support. [More, and for Kubernetes](operations.md#diagnostics).

**Where does it hurt?** [Nobody gets in](#nobody-gets-in) · [One person is refused](#one-person-is-refused) · [Signing in](#signing-in) · [An app doesn't open](#an-app-doesnt-open) · [Connectors](#connectors) · [Devices](#devices) · [Installing](#installing) · [Email and alerts](#email-and-alerts) · [Error codes](#error-codes)

## Nobody gets in

Go to the [outage runbook](outage.md#first-five-minutes-what-is-down). It starts with two commands that tell you which part is down.

## One person is refused

The message they see lists every reason. If they tell you the **Reference**, search for it in the **Audit log**. The entry shows which rules were checked and what was missing.

To try a rule without them: open the policy and use **Simulate**.

| Reason | Usual fix |
|---|---|
| Not a member of a group that has access | Add them to the group, or [write a rule](guides/policies.md) |
| Needs MFA, or a passkey | They sign in again with it. For passkeys: **Security → Add a passkey** |
| Device not registered | [Register it](guides/users.md#register-your-computer) |
| Device not managed | **Devices → device → Managed by IT** |
| Disk encryption, endpoint protection or version | Fix it on the computer. If it is wrong, run `dnb-agent facts` there: it says what it sees and why |
| Many people have device problems at the same moment | Your endpoint protection or device management may be down. See [Emergency mode](outage.md#emergency-mode) |
| Unusual activity on the account | **Risk signals**: look at the open ones, and resolve them if they are harmless |

## Signing in

| What you see | What to do |
|---|---|
| "Enter your organization" | Use the link with `?org=…`, or [verify your email domain](guides/single-sign-on.md#3-let-people-sign-in-with-just-their-email) |
| The account is locked | 5 wrong passwords lock it for 15 minutes. It still opens in a browser where the person has signed in before, with a passkey or with single sign-on. Otherwise wait. If it wasn't the person, look at the audit log |
| "Very many sign-ins are going on" | Someone is probably guessing passwords on a large scale. Passkeys and single sign-on keep working. [What to do](operations.md#many-bots-at-once) |
| The code from the authenticator app is refused | Check the phone's clock. Each code works once. [Diagnostics](operations.md#diagnostics) also reports a wrong clock on the server |
| "Ask IT for a setup link" | **Users → person → MFA setup link**: first [check it's really them](guides/administrator.md#check-its-really-them-before-a-reset), then send it |
| New or lost phone | The person recovers it themselves ("Lost your authenticator app?" when signing in), or **Users → person → Reset authenticator** after an identity check |
| "First confirm that the caller is really this person (identity check)" | A reset needs a verified identity check, started by you and not expired. [How](guides/administrator.md#check-its-really-them-before-a-reset) |
| An app says "Your sign-in was reset recently" | The waiting period after a reset: high and critical apps open again at the time shown. **Users → person → End now** ends it early |
| Single sign-on fails | [Single sign-on problems](guides/single-sign-on.md#problems) |
| No super admin can sign in | Use an [emergency account](outage.md#break-glass-access), or [recover access](multiple-organizations.md#recover-access) |

## An app doesn't open

| What you see | What to do |
|---|---|
| "Currently unavailable" | No connector of its group is healthy. See [Connectors](#connectors) |
| "The application's security certificate is not trusted" | The app uses your own certificate authority. [Tell DNB about it](configuration.md#trust-your-own-certificate-authority) |
| The browser warns about the certificate of `<app>.apps…` | Right after publishing, wait a few seconds. On one server, certificates are created only for published web apps. Then check that `*.apps…` points at the server |
| "The application is not set up right (HTTPS or plain HTTP)" | The app speaks the other one. Change **Connection** on its page (**Edit**) |
| Live updates or a web terminal in the app don't work | They use WebSockets, which need full access: with read-only access or on an unmanaged device they are refused. If your access is full, tell the app about its public address (`https://<name>.<apps domain>`): many apps compare it with where the page came from |
| It times out | The app sent nothing for 2 minutes ([setting](configuration.md#traffic-and-proxies)) |
| It opens, but its own login fails | The app may insist on its internal name: configure its external address as `https://<app>.apps…`. If it uses the browser's own password window (HTTP Basic) or sends a token in the `Authorization` header, it can't work: [DNB removes that header](how-it-works.md#limitations) |
| Saving or uploading is refused | The rule may be read-only. For big files, see [the upload limit](configuration.md#traffic-and-proxies) |

## Connectors

See [Problems](guides/connectors.md#problems) in the connector guide. For one that used to work: [Connector offline](outage.md#connector-offline).

## Devices

| What you see | What to do |
|---|---|
| The enrollment command fails | The code works once, for 10 minutes, and only in the agent that printed the link. Run `dnb-agent enroll` again for a new link |
| Registered, but the browser isn't linked | Run `dnb-agent claim` and open the link **on that computer** |
| `dnb-agent status` says it isn't enrolled, but it was | It was enrolled as another user. Run it with `sudo`, like the enrollment |
| Blocked although all is well | Usually *managed* is missing. Or the last report is older than a day: is the service running? |
| Endpoint protection isn't recognised | [Add its program name](guides/devices.md#3-decide-what-you-require) |
| The agent stopped by itself | The device was revoked. [Enroll it again and start its service](guides/devices.md#update-enroll-again-remove) |

## Installing

| What you see | What to do |
|---|---|
| `refusing to start: row-level security would not be enforced` | The database user is a superuser, has `BYPASSRLS`, lacks `CREATEROLE`, or the API's login role `dnb_login_…` may not log in (`pg_hba.conf`). Create it [as described](install-kubernetes.md#2-prepare-the-database), or, if `dnb_app` was made by someone else (a second installation on the same server), run `GRANT dnb_app TO <the database user> WITH ADMIN OPTION;` as database administrator. The log line before it gives PostgreSQL's own reason |
| `… is required in production`, `… must be a whole number` | The message names the [setting](configuration.md) |
| `DNB_ENCRYPTION_KEY is not the key this database was encrypted with` (diagnostics) | Put back the original key from your copy |
| Certificate error on the console (one server) | DNS doesn't point at the server yet, or ports 80 and 443 are closed. Run `docker compose logs gateway`. Fix DNS or the ports first, then run `docker compose restart gateway`: it tries at once. By itself it tries again every half hour, because Let's Encrypt locks a name after repeated failures |
| The invitation link expired | [Recover access](multiple-organizations.md#recover-access) creates a new one |

## Email and alerts

**Settings** shows the last error next to the mail server and each channel. Alerts aren't lost; they are sent when it works again.

| What you see | What to do |
|---|---|
| Username or password refused | Many providers need an *app password* or a sending account |
| Didn't answer in time | Port 587 uses STARTTLS, 465 uses TLS. Some hosting companies block outgoing mail |
| Internal address must be allowed | [`SMTP_ALLOWED_HOSTS`](configuration.md#email-updates-and-backups) |
| Teams says success, but nothing appears | Teams confirms only that it received the message. Check the workflow in Teams |

## Error codes

Every error has a code and a request ID, which you can search for in the audit log and the server's log.

| Code | Status | Meaning |
|---|---|---|
| `VALIDATION_FAILED` | 400 | Something entered is wrong. `details.fields` says what |
| `ORGANIZATION_REQUIRED` | 400 | The short name of the organization is needed |
| `UNAUTHENTICATED`, `INVALID_CREDENTIALS`, `MFA_REQUIRED` | 401 | Not signed in, wrong details, or the code is still missing |
| `ACCESS_DENIED`, `DEVICE_POSTURE_FAILED` | 403 | A rule refused. `details` has the reasons and fixes |
| `FORBIDDEN` | 403 | The role doesn't allow this |
| `REAUTH_REQUIRED` | 403 | Sign in again with a second factor first |
| `CSRF_FAILED` | 403 | Reload the page |
| `TENANT_SUSPENDED`, `QUOTA_EXCEEDED` | 403 | The operator suspended the organization, or a limit is reached |
| `NOT_FOUND` | 404 | It doesn't exist, or belongs to another organization |
| `CONFLICT` | 409 | The name is taken, something else uses it, or it would remove the last super admin |
| `RATE_LIMITED` | 429 | Too many requests. Wait a minute ([limits](configuration.md#limits)) |
| `NOT_SUPPORTED` | 501 | An AI agent tried to open a WebSocket to a published website |
| `UPSTREAM_ERROR` | 502 | The app or the identity provider failed |
| `CONNECTOR_UNAVAILABLE` | 503 | No healthy connector for this app |
| `INTERNAL` | 500 | A fault in DNB. Look for the request ID in the server's log |

**Reasons in decisions:** `NOT_ENTITLED`, `EXPLICIT_DENY`, `MFA_REQUIRED`, `STEP_UP_REQUIRED`, `DEVICE_NOT_REGISTERED`, `DEVICE_UNMANAGED`, `DEVICE_POSTURE_FAILED`, `LOCATION_BLOCKED`, `OUTSIDE_TIME_WINDOW`, `RISK_TOO_HIGH`, `SESSION_TOO_OLD`, `SENSITIVITY_GUARDRAIL`, `RECENT_RECOVERY`, `EMERGENCY_ONLY`, `APP_NOT_PUBLISHED`, `USER_DISABLED`, `CONNECTOR_UNAVAILABLE`. For software: [AI agents](guides/ai-agents.md#reasons-for-a-refusal).
