# Set it up

[1. Understand it](../how-it-works.md) → [2. Try it](../demo-walkthrough.md) → [3. Install it](../install.md) → **4. Set it up**

*The administrator guide.* From your first sign-in to your first colleagues opening apps. Plan about half a day for a pilot with one app; the rest can follow in the first week.

**Before you start:** DNB runs, and you have the sign-in link.

The console tracks the most important of these steps at **Admin → Onboarding**, in a slightly different order: do them in the order of this guide. Most steps turn green by themselves when the thing really works; a few you mark as done yourself.

![The onboarding checklist](../images/onboarding.png)

## First day: one working app

### 1. Secure your own account

1. Open the sign-in link and choose a password of at least 12 characters, unless you just did.
2. You land on **Security**. Click **Set up authenticator app**, scan the code with Google Authenticator, 1Password or a similar app, and type the 6 digits. Do it now: the invitation allows this for 30 minutes.
3. Sign out and in again with the code, then return to **Security** and **Add a passkey**. From now on use that: passkeys can't be phished.

### 2. Invite one colleague to test with

1. **Groups → Create group**, for example *Pilot*.
2. **Users → Invite user**, with that group. DNB shows a link, valid for 7 days. Send it over a channel you trust. Once [email](#4-turn-on-email-and-alerts) is set up, DNB sends it for you.

If your staff should sign in with Okta, Entra ID or Google from the start, set up [single sign-on](single-sign-on.md) first.

### 3. Connect your network and publish an app

1. **Deploy a connector.** This small program links the network in which the app lives to DNB. It needs a machine with Docker in that network, and only outgoing HTTPS.
   - In the console, open **Connectors**, click **Deploy connector**, and create a group for this network there, such as *Berlin office*. Then click **Generate install command**.
   - Copy the command it shows, and run it on that machine.
   - The group turns **healthy** within about 10 seconds. For two connectors, Kubernetes or problems, see [Connectors](connectors.md).
2. **Applications → Register application.** The wizard asks for:
   - the **internal address**, as seen *from the connector*, such as `wiki.corp.internal`, and its port, such as `443`;
   - the **Connection**: HTTPS or plain HTTP, as the app speaks it. An app with a certificate of your own authority needs [one more setting](../configuration.md#trust-your-own-certificate-authority): the connectivity test passes without it, but the app wouldn't open;
   - the **owner**, who may look after the app;
   - the **sensitivity**. Pick a harmless app and choose *Low*: higher levels need a registered device. [What each level requires](../how-it-works.md#the-ideas-behind-the-rules);
   - **who should access it**. For this first test, tick **Skip, I'll do it later**, because most templates offered here ask for a registered device too.
3. Click **Test connectivity** in the wizard, then publish.
4. **Policies → New policy.** Type *Allow Pilot to access Wiki with MFA* (with your app's name), click **Translate**, then **Use this**, and create the policy.
5. Ask your colleague to accept the invitation, set up their authenticator app, sign out and in again, and open the app in the portal. If they are refused, the portal says why.

**You now have a working installation.** Everything below makes it ready for more people.

## First week: ready for everyone

### 4. Turn on email and alerts

**Settings → Email**: enter your mail server, click **Save mail server**, then **Send test email**. Invitations are then emailed, and administrators hear about emergency access, locked accounts, offline connectors, failed backups and requests waiting for approval. For Slack and Teams, use **Settings → Alerts in Slack and Teams**. [Details and limits](../operations.md#email-and-alerts).

### 5. Let people sign in as they always do

Connect Okta, Entra ID, Google or another provider: [Single sign-on](single-sign-on.md). The same guide covers automatic accounts (SCIM) and signing in with just an email address.

### 6. Prepare for the day something fails

- **Two emergency accounts:** **Settings → Emergency access → New emergency account**. Print the details, seal them, and store the two envelopes in different places. They work when single sign-on doesn't. [How to use and test them](../outage.md#break-glass-access).
- **A second super admin**, so that nobody depends on one person.
- **Backups:** check that the Overview page shows no backup warning (on Kubernetes only with `backup.enabled`; otherwise nothing watches them). [Backup and restore](../operations.md#backup-and-restore).
- **The [outage runbook](../outage.md#outage-runbook):** read it once and keep a printed copy.

### 7. Register devices

Apps of medium sensitivity or higher open only from a registered computer. Roll out the agent, decide what you require, and mark your company's computers as managed: [Devices](devices.md).

### 8. Publish the other apps and write rules

Classify each app honestly, then write rules per team rather than per person: [Writing policies](policies.md). Teams can look after their own apps if you give them the *app owner* role: [Application owner guide](application-owners.md).

### 9. Know what is going on

![The Overview page](../images/overview.png)

- **Overview** shows refusals and their reasons. Many people refused for the same reason usually means one setting needs a change.
- **Audit log → Stream to your SIEM** sends every event to your log system.
- **Monitoring:** load the [metrics and alert rules](../operations.md#metrics) into Prometheus.

### 10. Go live

- [ ] The pilot group used it for a few days, and you fixed what stopped them
- [ ] Every app has the right sensitivity
- [ ] Two super admins with passkeys, and two sealed emergency accounts, tested
- [ ] A restore was tried once
- [ ] The [hardening checklist](../operations.md#security-hardening-checklist-production) is done
- [ ] Everyone got the [user guide](users.md) and the address of the portal

## Everyday tasks

| Task | Where |
|---|---|
| Someone leaves | Disable them at the identity provider if you use SCIM, or **Users → person → Disable**. They are signed out everywhere at once |
| Someone lost their phone | **Users → person → Reset authenticator**. First DNB makes you [check it's really them](#check-its-really-them-before-a-reset), then you send them the new setup link. The reset also removes their passkeys (one may have been on that phone) and any setup link still out there |
| People don't know whom to ask when they are refused | **Settings → Support contact**: a name, an email address or a phone number (not a web address). It is shown on the page that refuses them |
| Someone forgot their password | **Users → person → Reset password**. After the same [check](#check-its-really-them-before-a-reset), you get a one-time link (24 hours) to give them. Their old password stops working at once. When they use the link they are signed out everywhere, and high and critical apps wait, as after any reset |
| A laptop was lost or stolen | The owner clicks **Lost or stolen** on **My device** in the portal, or you click **Report lost** on their user page. [What happens](devices.md#lost-or-stolen-devices) |
| Someone can't open an app | **Audit log**, filter by the person. The entry lists every reason. Or open a policy and use **Simulate** |
| You suspect a stolen account | [Suspected account compromise](../outage.md#suspected-account-compromise) |
| Approve an app owner's request | **Policies**, the tab with pending requests |
| Give someone administrator rights | **Users → person → Admin roles**. [What each role may do](../roles.md) |

**"Confirm it's you".** Changes that would give lasting power need a sign-in with MFA in the last 30 minutes: administrator rights, resets, identity providers, SCIM tokens, connectors, the mail server, alerts and log destinations, and giving access (a policy, or approving a request). Otherwise DNB asks. With a passkey you stay on the page; signing in again clears what you typed.

**The last super admin** can't be disabled, deleted or lose the role or their way to sign in. Give someone else the role first.

## Check it's really them before a reset

People who take over accounts often call the help desk, pretend to be an employee who "lost their phone", and ask for a reset. Several large breaches started this way (MGM Resorts, 2023). So DNB resets an authenticator app, or gives out a setup link, only after an **identity check**. When you click **Reset authenticator** or **MFA setup link**, choose one:

| Check | How it works | Use it when |
|---|---|---|
| **Approval on a device they still have** (strongest) | The person sees "Did you ask for this?" in their portal and confirms. Only a browser where they signed in with their authenticator app or passkey can confirm | They lost their phone but are still signed in on their laptop |
| **Code to their work email** | DNB emails a 6-digit code; the caller reads it back to you. Five wrong codes end the check | They can read their work email. Needs [a mail server](../operations.md#email-and-alerts) |
| **A second administrator confirms** | You write how you checked (for example "ID checked in person"). A *different* administrator confirms it under **Users** | They have nothing left: a new joiner, or every device lost |

A check works once, only for the administrator who started it, and expires (15 minutes; 2 hours for a second administrator). No one can start a check for themselves or confirm their own.

If the person clicks **No, it wasn't me**, nothing is reset, their account gets a high risk signal and the security team is alerted (alert category "Account recovery and lost devices").

People can also recover by themselves (password, a code to their work email, and approval on another device where they are still signed in, if any). Not administrators: anyone with an admin role (app owners and auditors too) goes through this help-desk check, so that a password and a mailbox are never enough to reach the console.

**After every reset** (by you, or by the person through [self-service recovery](users.md#frequent-questions)):
- they are signed out everywhere, and get an email saying so;
- for 24 hours, apps marked **high** or **critical** stay closed to them (also for AI agents acting for them), and no new reset can start (a new setup link still can, if the last one expired). This protects them if someone else asked for the reset. Change the length (0 turns it off) under **Settings → Waiting period after a sign-in reset**, or end it early with **End now** on their user page.

