# Try it

[1. Understand it](how-it-works.md) → **2. Try it** → [3. Install it](install.md) → [4. Set it up](guides/administrator.md)

A 10-minute tour on your own computer, with invented people and apps. Nothing here can reach your network.

## Start it

You need [Node.js](https://nodejs.org) 22.18 or later and `make`.

```bash
git clone https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb
cd dnb
make dev          # Ctrl-C stops it, make reset deletes its data
```

Open <http://localhost:5173>. Everyone's password is `demo-only-Passw0rd!`. When you are asked for a code, click **Fetch demo code**.

**Tip:** use a private window for the second person, so that you stay signed in as the first.

## 1. Alice gets in

1. Sign in as `alice@demo.dnb.local`, an engineer.
2. Open **My device** and click **Use this demo device** next to *Alice's MacBook Pro*. It is healthy.
3. Go back to the apps and open **GitLab**. It is a private app: your browser reached it only through DNB.

## 2. Bob is refused, and told why

1. In a private window, sign in as `bob@demo.dnb.local` from Finance.
2. Choose *Bob's ThinkPad* under **My device**. It is blocked, because its disk isn't encrypted, and the page says how to fix that.
3. Open **Payroll**. DNB lists every reason why not, and what Bob can do about each.

## 3. Write a rule

1. In a new private window, sign in as `admin@demo.dnb.local`, the administrator.
2. **Policies → New policy**. Type `Allow Finance to access Grafana from registered devices with MFA` and click **Translate**. DNB shows what it understood; click **Use this**.
3. Before you save, **Run simulation** tries the rule on a person, and **Preview impact** shows who gains or loses access.

## 4. See what happened

Open the **Audit log**. Alice's and Bob's visits are there, each with the reason for the decision.

## 5. Take access away

1. Leave Alice's GitLab tab open.
2. As the administrator, open **Users → Alice** and click **Revoke sessions**.
3. Reload Alice's GitLab. She is out.

**That is DNB.** Next: **[3. Install it](install.md)** on a server of your own.

---

# More to try

What else there is, feature by feature: [Every feature, step by step](flows.md).

| Sign in as | Who | What you will see |
|---|---|---|
| `erin@demo.dnb.local` | Contractor with her own laptop | Only the wiki (read-only) and the echo service |
| `carol@demo.dnb.local` | Looks after some apps | Her apps, and asking for rules |
| `dave@demo.dnb.local` | Auditor | Everything, but can change nothing |

**Help-desk check:** as the administrator, open **Users → Erin → Reset authenticator**, choose **Code to their work email**, then **Fetch demo code**.
**Lost authenticator:** sign in as Alice, and at the code step click **Lost your authenticator app?**.

## The console (admin)
1. **Overview** shows stat cards, connector and device health, access decisions over the last 24 hours, top denial reasons, and the onboarding progress card. "Prod Postgres" appears as an *unhealthy app* because its connector group has no connector.
2. **Onboarding** is the 8-step checklist. Most steps are already green, derived from real state. "Connect your identity provider" is open; expand its troubleshooting help.
3. **Connectors.** "HQ Datacenter" is healthy (`hq-connector-sim`, heartbeat every 10 s). Open **Add connector** on "AWS eu-west-1" to see the token, the Docker/Kubernetes/Helm commands, the network requirements and the live "Waiting for connector…" indicator. Optionally run `npx tsx apps/connector/src/cli.ts --url http://localhost:8080 --token <token> --state-dir .data/connector-aws` in another terminal and watch it turn healthy (not the shown `npm run dev:connector`: it also starts the demo apps, which are running already).

## Policies in detail (admin)
1. **Policies** lists every policy with a one-line English summary. Note "Pilot: security keys for GitLab", which is in **monitor mode**.
2. **New policy → Describe it:** type `Allow Finance to access Grafana from registered devices with MFA` and click **Translate**. The *"Here's what I understood"* list fills the form, and the live preview shows the same sentence back.
3. **Simulate:** user *Bob Finance*, app *Grafana*, device *Bob's ThinkPad*, auth strength *password* gives **MFA required** with an explanation. Switch to *MFA* and run it again to get **Allowed**. Expand the trace to see each policy's evaluation.
4. **Preview impact** shows how many users gain or lose access. Save.

## A contractor with her own laptop (erin)
Use "Erin's personal laptop". **Team Wiki** opens as **Allowed in isolated browser**: unmanaged devices get isolated access to *low*-sensitivity apps only. GitLab isn't listed; its address says only that no such app is available to her.

Try **My device → Simulate location → KP** (demo only). The geo-block deny policy now refuses to open anything, with a location message. (An app that is already open in another tab stays open: only the portal knows the simulated place. Real locations come from your edge and are checked everywhere.)

## An application owner (carol)
**My applications** shows only Carol's apps. Open **Grafana**:
- health and connector status
- **Test connectivity** (the connector probes `127.0.0.1:9103`)
- **Who has access** (entitlement review)
- **Access log**
- **Rotate signing secret** (shown once)
- **Request a policy**, which waits for admin approval; as admin, approve it under Policies → **Pending requests**

## SSH, databases and other TCP services (alice)
In the portal, open **Lab echo service**. The dialog shows the command to run. Run the "Local demo" variant from the repository root:
```bash
npm run dnb -- connect echo --local-port 18443 --url http://localhost:8080
```
It prints a link: open it in the same browser. The portal shows a code; type it into the waiting client. Then:
```bash
nc 127.0.0.1 18443        # or: telnet 127.0.0.1 18443
```
Type a line and it comes back through the broker and the outbound-only connector. As admin, remove the "All staff → Lab echo service" policy (or end the session under **Access sessions**). The open connection closes within 30 seconds, and the audit log shows `tunnel.closed` with byte counts.

## The audit log in detail (admin or dave)
**Audit log:** choose *Access decisions* in the list of actions to see every decision, including the full explanation, risk context (score, auth strength, posture, country), source IP, device and request ID. Click **Verify integrity**: the SHA-256 chain is checked event by event. **Export NDJSON** gives SIEM-ready output. Monitor-mode disagreements appear as `policy.monitor_mismatch`.

## Under the hood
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
