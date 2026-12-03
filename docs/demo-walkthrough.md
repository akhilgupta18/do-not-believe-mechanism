# Try the demo

A 10-minute tour on your own computer, with invented people and apps. Nothing here can reach your network.

**Start it** (Node.js 22.18 or later, and `make`):

```bash
make dev          # Ctrl-C stops it, make reset deletes its data
```

Open <http://localhost:5173>. Everyone's password is `demo-only-Passw0rd!`. When you are asked for a code, click **Fetch demo code**.

| Sign in as | Who | What you will see |
|---|---|---|
| `alice@demo.dnb.local` | Engineer with a healthy company laptop | Gets in |
| `bob@demo.dnb.local` | Finance, laptop without encryption | Is refused, and told how to fix it |
| `erin@demo.dnb.local` | Contractor with her own laptop | Sees only the wiki, read-only |
| `carol@demo.dnb.local` | Looks after some apps | Her apps, and asking for rules |
| `dave@demo.dnb.local` | Auditor | Everything, but can change nothing |
| `admin@demo.dnb.local` | Super admin | The whole console |

**Short on time?** Do steps 3, 4 and 2.

**Tip:** use a private window for the second person, so that you stay signed in as the first.

## 1. Admin: orientation (admin@demo.dnb.local)
1. **Overview** shows stat cards, connector and device health, access decisions over the last 24 hours, top denial reasons, and the onboarding progress card. "Prod Postgres" appears as an *unhealthy app* because its connector group has no connector.
2. **Onboarding** is the 8-step checklist. Most steps are already green, derived from real state. "Connect your identity provider" is open; expand its troubleshooting help.
3. **Connectors.** "HQ Datacenter" is healthy (`hq-connector-sim`, heartbeat every 10 s). Open **Deploy connector** on "AWS eu-west-1" to see the token, the Docker/Kubernetes/Helm commands, the network requirements and the live "Waiting for connector…" indicator. Optionally run the shown `npm run dev:connector -- --url … --token …` command with `--state-dir .data/connector-aws` in another terminal and watch it turn healthy.

## 2. Policies: plain English, simulation, impact
1. **Policies** lists every policy with a one-line English summary. Note "Pilot: security keys for GitLab", which is in **monitor mode**.
2. **New policy → Describe it:** type `Allow Finance to access Grafana from registered devices with MFA` and click **Translate**. The *"Here's what I understood"* list fills the form, and the live preview shows the same sentence back.
3. **Simulate:** user *Bob Finance*, app *Grafana*, auth strength *password* gives **REQUIRE_MFA** with an explanation. Switch to *mfa* to get **ALLOW**. Expand the trace to see each policy's evaluation.
4. **Preview impact** shows how many users gain or lose access. Save.

## 3. End user: allowed (alice@demo.dnb.local)
1. Sign in with MFA. In the **Portal**, open **My device** and click *Use this demo device* on "Alice's MacBook Pro". It is healthy.
2. Back on the apps page, GitLab and Grafana are **Available**. Payroll does not appear (not entitled). Turn on *Show apps I can't access* to see it.
3. Click **GitLab**. It opens `http://gitlab.apps.localhost:8080/`. That is the app's **own origin**, isolated from the console. Behind it is a private app on `127.0.0.1:9102`, reached through the broker and the outbound connector. The page shows the identity the broker injected: email, groups, auth strength, decision and signature. (`*.localhost` resolves to your machine in Chrome, Edge and Firefox.)

## 4. End user: blocked with an explanation (bob@demo.dnb.local)
1. Sign in (Bob has no MFA) and choose *Use this demo device* for "Bob's ThinkPad". Posture is **blocked** because disk encryption is off, and the page tells him how to turn on BitLocker.
2. Open **Payroll**. Access is denied with:
   - *You are a member of Finance.*
   - *This app requires a phishing-resistant sign-in (security key or passkey).*
   - *Your device posture is unhealthy (failed: disk encryption).*
   - followed by what to do about each.
3. In **My device**, the device agent simulator lets him turn on *Disk encryption* and **Re-check posture**. The device becomes healthy. Payroll still asks for a security key (critical-app guardrail), and it is limited to business hours in Europe/Berlin.

## 4b. Native TCP with the dnb client (alice@demo.dnb.local)
In the portal, open **Lab echo service**. The dialog shows a single-use command valid for 5 minutes. Run the "Local demo" variant from the repository root, for example:
```bash
npm run dnb -- connect echo --code dnbc_… --local-port 18443 --url http://localhost:8080
nc 127.0.0.1 18443        # or: telnet 127.0.0.1 18443
```
Type a line and it comes back through the broker and the outbound-only connector. As admin, remove the "All staff → Lab echo service" policy (or end the session under **Access sessions**). The open connection closes within 30 seconds, and the audit log shows `tunnel.closed` with byte counts.

## 5. Contractor on an unmanaged laptop (erin@demo.dnb.local)
Use "Erin's personal laptop". **Team Wiki** opens with outcome **Browser isolation**: unmanaged devices get isolated access to *low*-sensitivity apps only. GitLab says *"You are not a member of a group that has access to this application."*

Try **Simulate location → KP** on the portal (demo only). The geo-block deny policy now blocks everything, with a location message.

## 6. Application owner (carol@demo.dnb.local)
**Applications** shows only Carol's apps. Open **Grafana**:
- health and connector status
- **Test connectivity** (the connector probes `127.0.0.1:9103`)
- **Who has access** (entitlement review)
- **Access log**
- **Rotate secret** (shown once)
- **Request a policy**, which waits for admin approval; as admin, approve it under Policies → **Pending requests**

## 7. Continuous verification and kill switch (admin)
While Alice has GitLab open:
- **Access sessions → Terminate** ends her app session.
- **Risk signals → Raise** a *critical* signal for Alice. Her next request to the GitLab tab (within 30 s) is denied with *"Unusual activity was detected on your account…"* and the session is ended automatically.
- **Users → Alice → Revoke sessions** signs her out everywhere.

## 8. Audit
**Audit log:** filter by `access.` to see every decision, including the full explanation, risk context (score, auth strength, posture, country), source IP, device and request ID. Click **Verify integrity**: the SHA-256 chain is checked event by event. **Export NDJSON** gives SIEM-ready output. Monitor-mode disagreements appear as `policy.monitor_mismatch`.

## 9. Under the hood
- <http://localhost:8080/api/docs>: every endpoint
- http://localhost:8080/metrics (`dnb_access_requests_total`, `dnb_policy_evaluation_duration_seconds`, `dnb_connectors`, …)
- Connector simulator logs in the `make dev` terminal (structured JSON)

---

# Two special demos

## Notifications
`make demo-notifications` (needs Docker) starts DNB with demo data, a mail catcher and a page that stands in for Slack and Teams. It sets up email, a Slack channel and a Teams channel, then causes real events and checks that each one arrives:

1. a colleague is invited by email;
2. an application owner asks for a policy;
3. someone guesses a password until the account is locked;
4. a connector goes down;
5. an emergency account is used while the mail server is down: Slack and Teams get the alert at once, the email follows when the server is back;
6. a backup fails.

Then it stays up, so you can look around and cause more: email at <http://localhost:8025>, Slack and Teams at <http://localhost:8026>, the console at <http://localhost:8080>. From another machine: `ssh -L 8080:localhost:8080 -L 8025:localhost:8025 -L 8026:localhost:8026 <server>`. Nothing leaves the machine. `DEMO_ARGS="--once"` stops when it is done; `--screens` also saves screenshots in `test-results/demo/`.

## Identity provider outage
`make demo-outage` (no Docker needed) starts DNB with demo data, a small identity provider ("Acme SSO") and the page that stands in for Slack. It plays an outage and checks every step:

1. calm times: single sign-on is set up, the administrator links their account to it, and passwords are turned off; GitLab is marked as critical; an emergency account is created;
2. the identity provider stops, and nobody can sign in;
3. an administrator signs in with the emergency account, and the alert arrives in the chat channel;
4. emergency mode opens GitLab to that session; every other app stays closed;
5. the identity provider is back: emergency mode and the session are ended, and the account gets new credentials (the opened envelope stops working);
6. a second outage, of the endpoint security vendor: emergency mode lets a registered laptop open GitLab although its status is unknown;
7. the audit log shows all of it.

Then it stays up so you can play the administrator yourself: it prints the emergency credentials and the steps. Type `down` and `up` to stop and start the identity provider, `code` for the authentication code, `quit` to end. Console <http://localhost:8080>, alerts <http://localhost:8026>, identity provider <http://localhost:8027>. From another machine: `ssh -L 8080:localhost:8080 -L 8026:localhost:8026 -L 8027:localhost:8027 <server>`. `DEMO_ARGS="--once"` stops when it is done; `--screens` also saves screenshots in `test-results/demo-outage/`.

---

Convinced? [Install it](install.md).
