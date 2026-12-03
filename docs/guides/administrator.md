# Administrator guide

From your first sign-in to your first colleagues opening apps. Plan about half a day for a pilot with one app; the rest can follow in the first week.

**Before you start:** DNB is [installed](../install.md) and you have the invitation link.

The console shows the same steps at **Admin → Onboarding**. A step turns green when the thing really works, not when you click it.

![The onboarding checklist](../images/onboarding.png)

## First day: one working app

### 1. Secure your own account

1. Open the invitation link and choose a password of at least 12 characters.
2. You land on **Security**. Click **Set up authenticator app**, scan the code with Google Authenticator, 1Password or a similar app, and type the 6 digits. Do it now: the invitation allows this for 30 minutes.
3. Sign out and in again with the code, then return to **Security** and **Add a passkey**. From now on use that: passkeys can't be phished.

### 2. Invite one colleague to test with

1. **Groups → Create group**, for example *Pilot*.
2. **Users → Invite user**, with that group. DNB shows a link, valid for 7 days. Send it over a channel you trust. Once [email](#4-turn-on-email-and-alerts) is set up, DNB sends it for you.

If your staff should sign in with Okta, Entra ID or Google from the start, set up [single sign-on](single-sign-on.md) first.

### 3. Connect your network and publish an app

1. **[Deploy a connector](connectors.md)** in the network where the app lives. The console shows the command. It turns **healthy** within seconds.
2. **Applications → Register application.** The wizard asks for:
   - the **internal address**, as seen *from the connector*, such as `wiki.corp.internal:443`;
   - the **owner**, who may look after the app;
   - the **sensitivity**. Pick a harmless app and choose *Low*: higher levels need a registered device. [What each level requires](../how-it-works.md#the-ideas-behind-the-rules);
   - **who should access it**. For this first test, tick **Skip, I'll do it later**, because the templates offered here ask for a registered device too.
3. Click **Test connectivity** in the wizard, then publish.
4. **Policies → New policy.** Type *Allow Pilot to access Wiki with MFA* (with your app's name), click **Translate**, then **Use this**, and create the policy.
5. Ask your colleague to accept the invitation, set up their authenticator app, sign out and in again, and open the app in the portal. If they are refused, the portal says why.

**You now have a working installation.** Everything below makes it ready for more people.

## First week: ready for everyone

### 4. Turn on email and alerts

**Settings → Email**: enter your mail server and click **Send test email**. Invitations are then emailed, and administrators hear about emergency access, locked accounts, offline connectors, failed backups and requests waiting for approval. For Slack and Teams, use **Settings → Alerts in Slack and Teams**. [Details and limits](../operations.md#email-and-alerts).

### 5. Let people sign in as they always do

Connect Okta, Entra ID, Google or another provider: [Single sign-on](single-sign-on.md). The same guide covers automatic accounts (SCIM) and signing in with just an email address.

### 6. Prepare for the day something fails

- **Two emergency accounts:** **Settings → Emergency access → New emergency account**. Print the details, seal them, and store the two envelopes in different places. They work when single sign-on doesn't. [How to use and test them](../operations.md#break-glass-access).
- **A second super admin**, so that nobody depends on one person.
- **Backups:** check that the Overview page shows no backup warning. [Backup and restore](../operations.md#backup-and-restore).
- **The [outage runbook](../operations.md#outage-runbook):** read it once and keep a printed copy.

### 7. Register devices

Apps of medium sensitivity or higher open only from a registered computer. Build and roll out the agent, decide what you require, and mark your company's computers as managed: [Devices](devices.md).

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
| Someone lost their phone | **Users → person → Reset authenticator**, then send them the new setup link |
| A laptop was lost or stolen | **Devices → device → Revoke device**, and **Users → person → Revoke sessions** |
| Someone can't open an app | **Audit log**, filter by the person. The entry lists every reason. Or open a policy and use **Simulate** |
| You suspect a stolen account | [Suspected account compromise](../operations.md#suspected-account-compromise) |
| Approve an app owner's request | **Policies**, the tab with pending requests |
| Give someone administrator rights | **Users → person → Admin roles**. [What each role may do](../roles.md) |
