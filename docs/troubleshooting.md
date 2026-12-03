# Troubleshooting

**First, for anything on the server:** in the folder of your installation, run

```bash
./diagnostics.sh
```

It names the problems it finds, also when DNB doesn't start, and makes one file you can send to support. [More, and for Kubernetes](operations.md#diagnostics).

**Where does it hurt?** [Nobody gets in](#nobody-gets-in) · [One person is refused](#one-person-is-refused) · [Signing in](#signing-in) · [An app doesn't open](#an-app-doesnt-open) · [Connectors](#connectors) · [Devices](#devices) · [Installing](#installing) · [Email and alerts](#email-and-alerts) · [Error codes](#error-codes)

## Nobody gets in

Go to the [outage runbook](operations.md#first-five-minutes-what-is-down). It starts with two commands that tell you which part is down.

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
| Many people have device problems at the same moment | Your endpoint protection or device management may be down. See [Emergency mode](operations.md#emergency-mode) |
| Unusual activity on the account | **Risk signals**: look at the open ones, and resolve them if they are harmless |

## Signing in

| What you see | What to do |
|---|---|
| "Enter your organization" | Use the link with `?org=…`, or [verify your email domain](guides/single-sign-on.md#3-let-people-sign-in-with-just-their-email) |
| The account is locked | 5 wrong passwords lock it for 15 minutes. It still opens in a browser where the person has signed in before, with a passkey or with single sign-on. Otherwise wait. If it wasn't the person, look at the audit log |
| "Very many sign-ins are going on" | Someone is probably guessing passwords on a large scale. Passkeys and single sign-on keep working. [What to do](operations.md#many-bots-at-once) |
| The code from the authenticator app is refused | Check the phone's clock. Each code works once. [Diagnostics](operations.md#diagnostics) also reports a wrong clock on the server |
| "Ask IT for a setup link" | **Users → person → MFA setup link**, and send it to them |
| New or lost phone | **Users → person → Reset authenticator** |
| Single sign-on fails | [Single sign-on problems](guides/single-sign-on.md#problems) |
| No super admin can sign in | Use an [emergency account](operations.md#break-glass-access), or [recover access](multiple-organizations.md#recover-access) |

## An app doesn't open

| What you see | What to do |
|---|---|
| "Currently unavailable" | No connector of its group is healthy. See [Connectors](#connectors) |
| "The application's security certificate is not trusted" | The app uses your own certificate authority. [Tell DNB about it](configuration.md#trust-your-own-certificate-authority) |
| The browser warns about the certificate of `<app>.apps…` | Right after publishing, wait a few seconds. On one server, certificates are created only for published web apps. Then check that `*.apps…` points at the server |
| It times out | The app sent nothing for 2 minutes ([setting](configuration.md#traffic-and-proxies)) |
| It opens, but its own login fails | The app may insist on its internal name. Configure its external address as `https://<app>.apps…` |
| Saving or uploading is refused | The rule may be read-only. For big files, see [the upload limit](configuration.md#traffic-and-proxies) |

## Connectors

See [Problems](guides/connectors.md#problems) in the connector guide. For one that used to work: [Connector offline](operations.md#connector-offline).

## Devices

| What you see | What to do |
|---|---|
| The enrollment command fails | The code works once, for 10 minutes. Get a new one |
| Registered, but the browser isn't linked | Run `dnb-agent claim` and open the link **on that computer** |
| `dnb-agent status` says it isn't enrolled, but it was | It was enrolled as another user. Run it with `sudo`, like the enrollment |
| Blocked although all is well | Usually *managed* is missing. Or the last report is older than a day: is the service running? |
| Endpoint protection isn't recognised | [Add its program name](guides/devices.md#3-decide-what-you-require) |
| The agent stopped by itself | The device was revoked. Enroll it again |

## Installing

| What you see | What to do |
|---|---|
| `refusing to start: row-level security would not be enforced` | The database user is a superuser, has `BYPASSRLS`, or may not use the role `dnb_app`. Create it [as described](install.md#b2-database), or run `GRANT dnb_app TO dnb;` as database administrator |
| `… is required in production`, `… must be a whole number` | The message names the [setting](configuration.md) |
| `DNB_ENCRYPTION_KEY is not the key this database was encrypted with` (diagnostics) | Put back the original key from your copy |
| Certificate error on the console (one server) | DNS doesn't point at the server yet, or ports 80 and 443 are closed. Run `docker compose logs caddy`. Fix DNS before you restart: Let's Encrypt limits repeated attempts |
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
| `CONFLICT` | 409 | The name is taken, or something else uses it |
| `RATE_LIMITED` | 429 | Too many requests. Wait a minute ([limits](configuration.md#limits)) |
| `UPSTREAM_ERROR` | 502 | The app or the identity provider failed |
| `CONNECTOR_UNAVAILABLE` | 503 | No healthy connector for this app |
| `INTERNAL` | 500 | A fault in DNB. Look for the request ID in the server's log |

**Reasons in decisions:** `NOT_ENTITLED`, `EXPLICIT_DENY`, `MFA_REQUIRED`, `STEP_UP_REQUIRED`, `DEVICE_NOT_REGISTERED`, `DEVICE_UNMANAGED`, `DEVICE_POSTURE_FAILED`, `LOCATION_BLOCKED`, `OUTSIDE_TIME_WINDOW`, `RISK_TOO_HIGH`, `SESSION_TOO_OLD`, `SENSITIVITY_GUARDRAIL`, `APP_NOT_PUBLISHED`, `USER_DISABLED`, `CONNECTOR_UNAVAILABLE`. For software: [AI agents](guides/ai-agents.md#reasons-for-a-refusal).
