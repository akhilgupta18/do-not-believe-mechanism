# Every feature, step by step

What DNB can do, and what happens when you use it. Each flow says who starts it, what happens, and how it ends. The link under it leads to the full guide.

New to DNB? Read [How it works](how-it-works.md) first.

```mermaid
flowchart LR
  A["1 · Reach<br/>an app"] --> B["2 · Sign in<br/>people"]
  B --> C["3 · Decide<br/>who may"]
  C --> D["4 · Check the<br/>computer"]
  D --> E["5 · Servers and<br/>databases"]
  E --> F["6 · Programs and<br/>AI agents"]
  F --> G["7 · See and<br/>improve"]
  G --> H["8 · Keep it<br/>running"]
```

| Part | Flows |
|---|---|
| **1. Reach an app** | [Connect a network](#connect-a-network) · [Publish an app](#publish-an-app) · [Open a website](#open-a-website) · [Open SSH, a database or another service](#open-ssh-a-database-or-another-service) · [Isolated access](#isolated-access) |
| **2. Sign in people** | [Invitation](#invitation) · [Single sign-on](#single-sign-on) · [Automatic accounts](#automatic-accounts) · [Guests](#guests) · [Lost phone or passkey](#lost-phone-or-passkey) |
| **3. Decide who may** | [A rule](#a-rule) · [Access for a while](#access-for-a-while) · [Access review](#access-review) · [Passkey each time](#passkey-each-time) · [A second administrator](#a-second-administrator) |
| **4. Check the computer** | [Register a computer](#register-a-computer) · [Check it all the time](#check-it-all-the-time) · [CrowdStrike and Defender](#crowdstrike-and-defender) · [Intune and Jamf](#intune-and-jamf) · [Lost or stolen](#lost-or-stolen) |
| **5. Servers and databases** | [Sign-in without keys and passwords](#sign-in-without-keys-and-passwords) · [Kubernetes](#kubernetes) · [In the browser](#in-the-browser) · [Recordings](#recordings) · [Watch live](#watch-live) · [Somebody has to watch](#somebody-has-to-watch) |
| **6. Programs and AI agents** | [CI jobs and services](#ci-jobs-and-services) · [An AI agent](#an-ai-agent) · [For a person](#an-agent-that-acts-for-a-person) · [Ask before each change](#ask-before-each-change) · [MCP servers](#mcp-servers) · [Stop an agent](#stop-an-agent) |
| **7. See and improve** | [Audit log](#audit-log) · [Unusual activity](#unusual-activity) · [Alerts](#alerts) · [Security score](#security-score) · [Security packs](#security-packs) |
| **8. Keep it running** | [Install without internet](#install-without-internet) · [Backup and restore](#backup-and-restore) · [Single sign-on is down](#single-sign-on-is-down) · [Device checks are down](#device-checks-are-down) · [Updates](#updates) · [Several organizations](#several-organizations) |

---

## 1. Reach an app

### Connect a network

*A security admin, once per network.*

1. In the console: **Connectors → Deploy connector**, and copy the command.
2. Run it on a machine in that network. The connector calls out to DNB, so your firewall needs no opening.
3. The group turns **healthy** within about 10 seconds.
4. From then on the connector renews its own certificate and secret.

Guide: [Connectors](guides/connectors.md)

### Publish an app

*An app owner or a security admin.*

1. **Applications → Register application**: the address as the connector sees it, the owner and the sensitivity.
2. **Test connectivity**, then **Publish**.
3. Nobody can open it yet. That takes [a rule](#a-rule).

Guide: [Application owners](guides/application-owners.md#1-publish-your-app)

### Open a website

*Anyone, from the portal.*

```mermaid
flowchart LR
  P["Person clicks<br/>the app"] --> Q{"Does a rule<br/>allow it now?"}
  Q -->|yes| O["App opens at<br/>its own address"]
  Q -->|no| R["Reasons, and<br/>how to fix them"]
  O --> N["Next click:<br/>checked again"]
  N --> Q
```

1. The person clicks the app in the portal.
2. DNB looks at the person, the sign-in, the computer, the place and the risk.
3. **Yes:** the app opens. **No:** the portal says why, and what to do about it.
4. DNB goes on checking. Take the access away, and the next click is refused.

If the app itself doesn't answer, the portal says so. Nobody takes an outage for a refusal.

Guide: [Users](guides/users.md#open-an-app)

### Open SSH, a database or another service

*Anyone, with the program `dnb`.*

1. The portal shows a command, `dnb connect …`. The person runs it and opens the link it prints.
2. The portal shows a code. The person types it into that `dnb`; it works nowhere else.
3. They connect their usual program to their own computer. The traffic goes through DNB.
4. DNB checks every 30 seconds whether it is still allowed, and closes the connection if not. After an hour at the latest it ends.

Guide: [Users](guides/users.md#use-ssh-databases-and-similar)

### Isolated access

*For computers you don't manage. You allow it in a rule.*

1. Someone opens a low-sensitivity website from a computer that isn't registered.
2. They can read it. Changes and downloads are refused.

It is a restricted mode, not a remote browser: [Limitations](how-it-works.md#limitations)

---

## 2. Sign in people

### Invitation

1. A security admin chooses **Users → Invite user**. DNB emails a link, or shows it to copy.
2. The person opens it within 7 days and chooses a password.
3. They set up an authenticator app, and better a passkey too.

Guide: [Set it up](guides/administrator.md#2-invite-one-colleague-to-test-with)

### Single sign-on

1. A super admin adds Okta, Entra ID, Google or another provider, and runs a test login.
2. People click **Continue with …** and sign in as they always do.
3. DNB takes over the groups you mapped, and notes how strong the sign-in was.
4. When it works for everyone, turn passwords off.

Guide: [Single sign-on](guides/single-sign-on.md)

### Automatic accounts

1. A security admin or super admin creates a SCIM token and enters it at the provider.
2. The provider creates accounts and keeps the groups up to date.
3. Someone leaves: the provider disables them, and DNB signs them out everywhere at once. People with a role (administrators, app owners, auditors) are the exception: DNB refuses, alerts the administrators, and one of them disables the account in the console.

Guide: [SCIM](guides/single-sign-on.md#4-create-and-disable-accounts-automatically-scim)

### Guests

*People of another company, for a few apps and a limited time.*

```mermaid
flowchart LR
  I["Admin invites:<br/>who, which apps,<br/>until when"] --> V{"Someone of yours<br/>vouches?"}
  V -->|yes| L["Guest gets a link,<br/>creates a passkey"]
  V -->|no| X["No invitation"]
  L --> U["Opens these apps,<br/>only looks"]
  U --> W{"A week before<br/>the end: extend?"}
  W -->|yes| U
  W -->|no| Z["Access ends<br/>by itself"]
```

1. **Guests → Invite a guest**: the person, the apps, the number of days, and who vouches for them.
2. The one who vouches confirms in the portal. Before that no invitation goes out.
3. The guest opens the link and creates a passkey. There is no password.
4. They see only the apps you share, and only look, unless you lift that for them.
5. On the last day the access ends by itself. The one who vouches can extend it or end it early.

Guide: [Guests](guides/administrator.md#guests)

### Lost phone or passkey

1. The person clicks **Lost your authenticator app?** and proves who they are: password, a code by email, and a device where they are still signed in, if there is one.
2. Or they call the help desk. The administrator must first run an identity check; only then can they reset.
3. The person is signed out everywhere and sets up the new phone.
4. For 24 hours, apps marked high or critical stay closed, in case it wasn't them.

Administrators always go through the help desk.

Guide: [Check it's really them](guides/administrator.md#check-its-really-them-before-a-reset)

---

## 3. Decide who may

### A rule

*A security admin. App owners can ask for one.*

1. Write a sentence: *Allow Finance to access Grafana from registered devices with MFA*. **Translate** turns it into a rule.
2. **Simulate** it with a real person, and see under **Preview impact** who gains or loses access.
3. Save it, or put it on trial first (*monitor mode*): DNB then only notes what it would do.
4. It counts from the next request.

An app owner describes the rule they need on the app's page. It counts once a security admin approves it.

Without a rule the answer is no. A rule that forbids wins. The app's sensitivity adds requirements that no rule can weaken.

Guide: [Writing policies](guides/policies.md)

### Access for a while

*For people who need an app now and then. Off until you switch it on for the app.*

```mermaid
flowchart LR
  A["Person asks:<br/>why, how long"] --> B{"Owner or<br/>security admin"}
  B -->|approves| C["App opens, if sign-in and<br/>computer meet its rules"]
  B -->|refuses| D["Person gets<br/>the answer"]
  C --> E["Ends by itself"]
```

1. The person turns on **Show apps I can't access**, clicks the app, and says why and for how long.
2. The app's owner decides, or a security admin. For high and critical apps it has to be a security admin.
3. The approval says *who*. The person still has to meet what the app asks: sign-in, computer, place, hours.
4. At the end the access is gone, and open sessions end with it.

Guide: [For the person](guides/users.md#ask-for-an-app-for-a-while) · [For the owner](guides/application-owners.md#3-ask-for-access-rules)

### Access review

*Who still needs their access? Once, or repeated by itself.*

1. A security admin starts a review: which apps, how many days, and what happens to access nobody confirms.
2. Each app's owner gets an email and answers for each person: **Still needed** or **Remove**. They see when the person last used it.
3. **Remove** ends the access at once. If a security admin removed it, the owner can't give it back.
4. At the deadline, what nobody confirmed is removed, or only reported: as you chose.
5. **Export CSV** is your evidence.

Guide: [Access reviews](guides/administrator.md#access-reviews)

### Passkey each time

*For apps where a thief would do damage. The owner switches it on.*

1. The person opens the app.
2. The browser asks for their fingerprint, face, PIN or security key, at that moment.
3. The app opens. After an hour at the latest, the next opening asks again.

A stolen browser session is then not enough.

Guide: [Ask for a passkey each time](guides/application-owners.md#ask-for-a-passkey-each-time)

### A second administrator

*For risky changes. Off until a super admin switches it on.*

```mermaid
flowchart LR
  A["Admin deletes a rule,<br/>names an admin or<br/>loosens a protection"] --> B["Nothing changes yet.<br/>It waits under Approvals"]
  B --> C{"Another<br/>administrator"}
  C -->|approves| D["DNB checks again<br/>and makes the change"]
  C -->|"refuses, or 7 days pass"| E["Nothing changes"]
```

1. An administrator makes a risky change. DNB stores it instead of doing it.
2. Other administrators get an alert and see under **Approvals** what would change.
3. A different one approves, with a fresh sign-in. If something changed meanwhile, it has to be asked again.

Making things stricter never waits.

Guide: [A second administrator](roles.md#a-second-administrator-for-risky-changes)

---

## 4. Check the computer

### Register a computer

1. IT installs the device agent (Linux, macOS, Windows).
2. The person opens **My device** in the portal and runs the command it shows, on that computer. On Windows, IT runs the installation script instead.
3. A link opens and the portal shows a code. They type it into the command within 10 minutes, and stay signed in until then: signing out ends the code.
4. The computer creates its own key and gets a certificate, which the agent puts into the person's browsers and renews.
5. IT marks company computers as **managed**. Nobody can say that about their own.

Where the computer has a security chip (TPM, Secure Enclave), its key stays in there.

Guide: [Devices](guides/devices.md#2-install-the-agent)

### Check it all the time

1. The agent reports every 5 minutes: disk encryption, firewall, endpoint protection, system version. On Linux also updates, screen lock, administrators and software, if you ask for it.
2. Something important is switched off: DNB knows within about a minute.
3. The computer turns to *warning* or *blocked*, and apps that require a healthy one refuse from the next click. The person sees what to fix.
4. They fix it, and within about a minute it works again.

You choose what is required under **Settings → Device posture**.

Guide: [Decide what you require](guides/devices.md#3-decide-what-you-require)

### CrowdStrike and Defender

1. A security admin connects the service with a key that can only read, and confirms which computer is which.
2. DNB asks for new alerts every minute.
3. An alert becomes a risk signal for the computer and its owner. Sensitive apps close.
4. The alert is closed there, and the signal ends here.

Not yet tested with a real account. Other products report through a webhook.

Guide: [Endpoint protection](guides/devices.md#5-connect-device-management-and-endpoint-protection)

### Intune and Jamf

1. A security admin connects the service with a key that can only read, and confirms which computer is which.
2. A linked computer counts as **managed** for as long as it is managed there.
3. Intune finds it out of order, or it is retired there: apps that require a managed, healthy computer close within about ten minutes.
4. It is in order again, and so is access.

Not yet tested with a real account.

Guide: [Intune and Jamf Pro](guides/devices.md#intune-and-jamf-pro)

### Lost or stolen

1. The owner clicks **Lost or stolen** under **My device**, or an administrator chooses **Report lost**.
2. The computer is locked out for good, its apps close, and the security team gets an alert.
3. The owner is signed out everywhere, except in the browser that reported it.

Guide: [Lost or stolen devices](guides/devices.md#lost-or-stolen-devices)

---

## 5. Servers and databases

### Sign-in without keys and passwords

*SSH, PostgreSQL, MySQL and MariaDB. Off until you set it up for an app.*

```mermaid
flowchart LR
  A["Person opens<br/>the app"] --> B{"Allowed?"}
  B -->|yes| C["DNB signs in for them"]
  C --> D["SSH: a certificate<br/>for 5 minutes"]
  C --> E["Database: a user<br/>for this connection"]
  D --> F["They work.<br/>DNB records"]
  E --> F
  F --> G["The end: the database<br/>user is removed"]
```

1. The owner chooses **Sign-in by DNB → Set up** on the app's page, and tests it.
2. A person opens the app. They need no key and no password.
3. DNB signs in for them. The server's own log shows who it was.
4. They work, and DNB records the session.
5. When they leave, nothing is left that somebody could steal.

Guide: [SSH and databases](guides/ssh-and-databases.md)

### Kubernetes

1. An administrator of the cluster gives DNB an account that may only act for the groups you name.
2. A person runs `dnb connect`, then `kubectl` as usual.
3. The cluster sees them under their own name (`dnb:alice@example.com`), and its own rules decide.
4. Every request is in the audit log. Terminals in containers are recorded.

Guide: [Kubernetes](guides/kubernetes.md)

### In the browser

1. The person clicks the server or database in the portal and chooses **Open in the browser**.
2. A terminal opens, or a page for SQL. There is nothing to install.
3. The same rules, recordings and watchers count as with `dnb`. It ends when they close the page.

Guide: [In the browser](guides/ssh-and-databases.md#in-the-browser)

### Recordings

1. The person is told that the session is recorded.
2. DNB keeps what the terminal showed, commands, and database statements, encrypted.
3. If something can't be recorded, the session ends.
4. Security admins and auditors play it back under **Recordings**. That they looked is in the audit log.
5. After 90 days it is deleted.

Guide: [Recordings](guides/ssh-and-databases.md#recordings)

### Watch live

1. Under **Recordings**, a security admin or auditor chooses **Watch** on a running session, and sees it about 2 seconds later.
2. A security admin can choose **End session**. It closes at once.

Guide: [Watch a running session](guides/ssh-and-databases.md#watch-a-running-session-and-end-it)

### Somebody has to watch

*For servers where nobody should work alone. You switch it on for the app.*

```mermaid
flowchart LR
  A["Person connects"] --> B["The session waits.<br/>Security admins<br/>get an alert"]
  B --> C{"Somebody comes<br/>within 10 minutes?"}
  C -->|yes| D["It starts, and<br/>they watch"]
  C -->|no| E["It is closed"]
  D --> F["They stop watching:<br/>it ends"]
```

1. The person connects. Nothing reaches the server yet.
2. A security admin, not the same person, chooses **Let it start, and watch**.
3. The session runs while they watch, and ends about 90 seconds after they stop.

On a Kubernetes cluster this holds back terminals and commands in containers (`kubectl exec`, `kubectl attach`). Other requests, such as `kubectl delete`, have nothing to watch: they go through at once and are in the audit log.

Guide: [Somebody has to watch](guides/ssh-and-databases.md#somebody-has-to-watch)

---

## 6. Programs and AI agents

### CI jobs and services

*GitHub Actions, GitLab, programs in Kubernetes. No secret is stored.*

```mermaid
flowchart LR
  A["A job starts"] --> B["Its platform signs<br/>which job it is"]
  B --> C{"Exactly the one<br/>you named?"}
  C -->|yes| D["Access for minutes,<br/>where a rule allows it"]
  C -->|no| E["Refused, and says<br/>what differs"]
  D --> F["The command ends,<br/>the way closes"]
```

1. A security admin creates a *service account* under **Agents**, and names the repository and branch, or the Kubernetes service account.
2. They give it access to an app.
3. The job runs `dnb connect … -- command`. DNB checks the token of the platform, opens the way, and closes it after the command.

Guide: [Services and CI jobs](guides/services.md)

### An AI agent

1. A security admin creates the agent under **Agents**. It gets an identity of its own.
2. **Give access** says which apps, and whether it may only read.
3. The agent asks for a short-lived token and signs every request with its own key. A copied token is useless.
4. Every request is checked, and noted with the reason.

Guide: [AI agents](guides/ai-agents.md)

### An agent that acts for a person

1. The person opens **AI agents** in the portal, chooses the agent, the apps and for how long.
2. The agent may do only what its own rule, the person's grant and the person's own rights all allow.
3. The person takes it back, or leaves: it stops with the next request.

Guide: [Act for a person](guides/ai-agents.md#4-act-for-a-person)

### Ask before each change

```mermaid
flowchart LR
  A["Agent wants to<br/>change something"] --> B["The request waits"]
  B --> C{"The person reads<br/>the whole request"}
  C -->|approves| D["Exactly this one<br/>goes through, once"]
  C -->|"refuses, or 10 minutes pass"| E["It isn't sent"]
```

1. The agent reads freely. When it wants to change something, the request waits.
2. The person sees in the portal which agent, which app and the whole content.
3. They approve or refuse within 10 minutes. An approval counts for exactly this request, once.

Guide: [Ask before each change](guides/ai-agents.md#ask-before-each-change)

### MCP servers

*An MCP server gives agents tools. DNB stands in front of it.*

1. Publish it as a web app and switch on **This is an MCP server**. Only agents reach it then.
2. In the agent's rule, list the tools it may use, and the values it may send.
3. The agent sees only these tools. DNB checks each call before it reaches the server, and a refused call says why.

Guide: [MCP servers](guides/ai-agents.md#mcp-servers-which-tools-with-which-values)

### Stop an agent

1. **By itself:** after 20 refusals within 5 minutes DNB suspends an agent.
2. **It behaves unlike itself:** a new app, new kinds of changes or a flood of requests. You get an alert, and DNB can stop it, if you choose that.
3. **By you:** **Disable agent**, or the kill switch for all of them.

Guide: [Keep control](guides/ai-agents.md#5-keep-control)

---

## 7. See and improve

### Audit log

1. Every sign-in, decision and change is noted: who, what, when, from where, and why.
2. Auditors search it, and export it.
3. **Verify integrity** shows whether anyone has changed it.
4. If you connect your own log system (SIEM), it gets every entry too.

Two more logs are off until you switch them on: every request people make to apps, and who opened pages about other people.

Guide: [Auditors](guides/auditors.md) · [Log what people do in apps](guides/administrator.md#log-what-people-do-in-apps)

### Unusual activity

*On from the start.*

1. DNB compares each sign-in with the person's own last 90 days, and downloads with their last 30.
2. Impossible travel, a new country, browser or time of day, or far more data than usual raises a risk signal.
3. The risk rises. Rules with a risk limit react at once, and administrators get an alert if it is serious.
4. The signal ends by itself, or you resolve it.

Guide: [Unusual activity](guides/administrator.md#unusual-activity)

### Alerts

1. A super admin sets up a mail server (or Microsoft 365 or Google, without a password), Slack or Teams, and sends a test.
2. When something important happens (an emergency account is used, a backup fails, a request waits), the first alert arrives within about 10 seconds. What follows within two minutes comes together in one message; emergencies don't wait.
3. If the mail server is down, alerts wait and are sent later.

Guide: [Email and alerts](operations.md#email-and-alerts)

### Security score

1. DNB looks at what is really set up and gives a score, with the next step for each gap.
2. Every week the administrators get a report by email.
3. Past reports stay in the console for 3 years.

Guide: [Security score](guides/security-score.md)

### Security packs

1. A super admin chooses a pack, such as *Small company baseline* or *Against a taken-over computer*.
2. **Review and apply** shows each change, and who doesn't meet it yet.
3. One click applies it. A pack only makes things stricter.

Guide: [Security packs](guides/security-score.md#security-packs)

---

## 8. Keep it running

### Install without internet

1. On a computer with internet, `scripts/offline-bundle.sh` makes one file with the images, files and guides.
2. You carry it to the server and put a certificate of your company there.
3. `./setup.sh --offline` installs it. DNB asks nobody outside.

Guide: [Install without internet access](install-offline.md)

### Backup and restore

1. Every day DNB makes a backup and encrypts it (on Kubernetes once you switch it on). The server can write backups but not read them.
2. The console warns when one is missing or failed.
3. To restore, you need the private key that you keep offline. One command checks the backup, and a second one puts it in place.

Guide: [Backup and restore](operations.md#backup-and-restore)

### Single sign-on is down

1. An administrator opens a sealed envelope with an emergency account and signs in under **Emergency sign-in**.
2. Everyone is told: an alert, and a red banner for all administrators.
3. The session ends after 60 minutes.
4. Afterwards, **Reseal** the account and look through what was done.

Guide: [Break-glass access](outage.md#break-glass-access)

### Device checks are down

1. Beforehand, a super admin marks critical apps as **eligible for emergency mode**.
2. The device checks fail for everyone: a security admin turns emergency mode on for the app, for 4 hours at most.
3. A registered device is then enough. Sign-in and rules still count.
4. It ends by itself. The audit log shows who got in because of it.

Guide: [Emergency mode](outage.md#emergency-mode)

### Updates

1. Each release comes with a signed list of versions and known holes. You import it once a month, or let DNB fetch it twice a day.
2. If the running version has a known hole, DNB raises an alert.
3. You make a backup and start the new version. It updates the database by itself.

Guide: [Upgrade](operations.md#upgrade) · [Updates](operations.md#updates)

### Several organizations

1. The operator creates an organization with the operator API.
2. Its first administrator gets a link and sets up everything else.
3. The database itself keeps the organizations apart. What the operator does is in a log of its own.

Guide: [Several organizations](multiple-organizations.md)
