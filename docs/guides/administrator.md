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
   - the **connector group**: the one you just created;
   - the **owner**, who may look after the app;
   - the **sensitivity**. Pick a harmless app and choose *Low*: higher levels need a registered device. [What each level requires](../how-it-works.md#the-ideas-behind-the-rules);
   - **who should access it**. For this first test, tick **Skip, I'll do it later**, because most templates offered here ask for a registered device too.
3. Click **Test connectivity** in the wizard, then **Publish**. DNB shows a *signing secret*, once. You need it only if the app itself should [know who is calling](application-owners.md#4-know-who-is-calling-in-your-app); you can make a new one any time, so close the window with **I've stored it safely**.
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
| Someone leaves | Disable them at the identity provider if you use SCIM, or **Users → person → Disable**. They are signed out everywhere at once. **They had a role** (app owner, auditor or any administrator)? Then SCIM may not touch the account: disable it here yourself. DNB alerts you when the provider tried |
| Someone lost their phone | **Users → person → Reset authenticator**. First DNB makes you [check it's really them](#check-its-really-them-before-a-reset), then you send them the new setup link. The reset also removes their passkeys (one may have been on that phone) and any setup link still out there |
| Someone lost their passkey and has no authenticator app | **Users → person → Passkeys → Revoke** the lost one, then **Setup link for a passkey** (**MFA setup link**, if they have a DNB password). After the same [check](#check-its-really-them-before-a-reset) you get a one-time link (24 hours) to give them |
| Someone should be out of an app now, but keep their rights | **Access sessions** lists who has which app open, since when and from where. **Terminate** closes one at once; the person can open the app again if the rules still allow it |
| You know something about a person that DNB can't see | **Risk signals → Raise signal**: a person, what it is and how bad. Rules with a risk limit and the minimum requirements react at once, as to DNB's own signals. **Resolve** it when it is over |
| People don't know whom to ask when they are refused | **Settings → Support contact**: a name, an email address or a phone number (not a web address). It is shown on the page that refuses them |
| Someone forgot their password | **Users → person → Reset password**. After the same [check](#check-its-really-them-before-a-reset), you get a one-time link (24 hours) to give them. Their old password stops working at once. When they use the link they are signed out everywhere, and high and critical apps wait, as after any reset |
| A laptop was lost or stolen | The owner clicks **Lost or stolen** on **My device** in the portal, or you click **Report lost** on their user page. [What happens](devices.md#lost-or-stolen-devices) |
| Someone can't open an app | **Audit log**, filter by the person. The entry lists every reason. Or open a policy and use **Simulate** |
| You suspect a stolen account | [Suspected account compromise](../outage.md#suspected-account-compromise) |
| Approve an app owner's request | **Policies**, the tab with pending requests |
| Give someone administrator rights | **Users → person → Admin roles**. [What each role may do](../roles.md) |

**"Confirm it's you".** Changes that would give lasting power need a sign-in with MFA in the last 30 minutes: administrator rights, invitations (also of guests), resets, identity providers, SCIM tokens, connectors, AI agents and their keys, emergency accounts, access reviews, devices marked as managed, the mail server, alerts and log destinations, giving access (a policy, or approving a request), and loosening a protection. Otherwise DNB asks. With a passkey you stay on the page; signing in again clears what you typed.

**The last super admin** can't be disabled, deleted or lose the role or their way to sign in. Give someone else the role first.

## Guests

A contractor, an auditor, a partner: someone of **another company** who needs a few apps for a while. (Invite your own people under **Users**.)

1. **Guests → Invite a guest.** Give their name, company and email address, the apps, and after how many days it ends (30 by default, at most 365).
2. **Who vouches for them?** Someone of yours who knows them. If that isn't you, they get an email and confirm in the portal, under **Guests you vouch for**. Before that there is no invitation, and the guest can't sign in.
3. The guest opens the link in the invitation and creates a **passkey**. There is no password and nothing to install. The link works for 7 days, until the passkey exists.

**What guests can do**

- They open the apps you shared with them, or with a group you put them in, and see nothing else of your organization: no other apps, people or AI agents.
- They only **look**: no changes, no downloads, on web apps of low or medium sensitivity. That is why they need no registered device. To lift it for one guest: **Change → Restricted: only look**. They then need what your own people need, such as a registered device.
- **Rules for "everyone" or for a role never give guests access.** Rules that block do apply to them.
- They can't get administrator roles, ask for apps, vouch for others, or let an AI agent act for them.

**When it ends.** Apps close to the second, and the account is disabled within a minute. A week before, the person who vouches gets an email and can extend it by 30 days at a time. An administrator can give up to 365. If they leave your organization, their guests' access ends too: choose someone else before (**Change → Who vouches for them**).

**They come back** through your organization's sign-in link, with **Sign in with a passkey**: also where password sign-in is off for your own people.

**They lost their phone?** Make sure that it is really them who asks. Then **New link**: it removes their passkeys, signs them out and starts from the invitation.

**Many guests of one partner?** Add the partner's own sign-in under [Identity providers](single-sign-on.md) (it has to be OpenID Connect), open it, choose **Edit → For guests only**, and list the partner's email domains under **Who may sign up**. Guests with such an address can then use it instead of a passkey, and lose access when they leave the partner. Each app you share with a guest directly needs a second factor, so the partner's provider must report one ([how you see it](single-sign-on.md)); if it doesn't, those guests sign in but these apps stay closed, and they need a passkey after all. It signs in invited guests only: never strangers, and never your own people.

## Access reviews

People change teams and keep their old access. A review asks, for each person and app: *do they still need it?*

1. **Access reviews → Start a review.** Choose the apps by sensitivity, how many days people have to answer, and what happens to access nobody confirms: **remove** it, or **keep** it and only report.
2. The **owner** of each app gets an email (if a [mail server](#4-turn-on-email-and-alerts) is set up) and answers under **Access reviews**. They see when each person last used the app, and through which policy they have access. You answer for apps without an owner, and for the owners' own access. Nobody answers for themselves.
3. **Remove** ends the access at once, with the person's open sessions. Until the review ends, an answer can be changed. Your **Remove** is final for the app's owner: only a security admin can give that access back. If an app gets a new owner meanwhile, its questions go to them. Three days before the end, owners with open questions get a reminder.
4. At the deadline the review closes. **Export CSV** has every question, answer and outcome, as evidence for an audit.

To repeat it, set **Repeat** on the same page (every month to every year). Only super admins can. Guests are asked about, too. An owner who doesn't have the app owner role isn't asked: security admins are.

**What "removed" means.** The person's groups and your policies stay as they are, but for this person and this app they no longer count. That holds until you give the access back: on the person's page, or on the app's page under **Who has access**. Adding them to another group doesn't bring it back. They can still [ask for temporary access](users.md#ask-for-an-app-for-a-while).

**Before the first review**, check that every app has the right owner. With *remove*, an owner on holiday means that people lose access: choose *keep* for the first one, and see what comes back.

## Unusual activity

DNB compares every sign-in with the person's own last 90 days, and what they take out of each app with their last 30 days. What doesn't fit raises a **risk signal**:

| What | How serious |
|---|---|
| A country nobody could have reached since the last sign-in | High in a browser they never used, otherwise medium |
| A country they haven't signed in from | Low; medium together with a new browser or an odd time |
| A browser they never used, or a time of day they never sign in at | Low; medium together |
| Over 1 GB from one app in about two hours, and five times their busiest hour there (5 GB if they are new to the app), or over 10,000 requests and five times as many as usual (50,000 if they are new to it) | Medium |

Policies with a risk limit and the minimum requirements react at once: low adds 10 points, medium 25, high 50. One odd thing alone therefore closes nothing in an ordinary setup.

- Signals **end by themselves**: low after a day, medium after 3 days, high after a week. If you know it was them, resolve it sooner under **Risk signals**; the same download is then not reported again.
- Medium and high ones are alerted (**Settings → Alerts → Account recovery, lost devices and unusual activity**).
- **If it wasn't them:** end their sessions and reset their sign-in, as for [a stolen account](../outage.md).
- Countries must be switched on once: [Rules about countries](policies.md#rules-about-countries). A VPN can look like travel.
- After **Revoke sessions** on a person's page, all of their browsers count as new.
- To turn it off: **Settings → Sign-in → Notice unusual activity**. DNB then no longer compares and raises no signals, but it still keeps the time, country and browser status of sign-ins for 90 days, and hourly totals per person and app for 31 days. Tell your staff, if your law asks for it.

## Prepare for a taken-over computer

Nobody can stop someone who controls a computer from using what is open on it at that moment, and DNB can't either. You can make it less likely, keep the damage small, and notice it:

1. **On the computers:** no administrator rights for everyday work, updates, disk encryption, endpoint protection. DNB can refuse access where they are missing ([Devices](devices.md#3-decide-what-you-require)).
2. **Connect your endpoint protection** ([CrowdStrike, Defender](devices.md#crowdstrike-falcon-and-microsoft-defender)). It is the best witness: a taken-over computer says about itself that all is well.
3. **Security score → Against a taken-over computer.** One click: high and critical apps ask for a passkey each time they are opened and close when the risk rises, and risky changes by one administrator wait for a second one (this needs two super admins). Linux computers that miss security updates count as unhealthy, so high and critical apps refuse them; administrator accounts and Secure Boot are checked there, too (a warning). And high and critical apps stay closed for 48 hours after a sign-in was reset. It shows what would change, and who has no passkey yet, before you apply it. Security keys that have to be touched are best: malware can't touch them.
4. **Narrow access:** no rule that lets everyone into a sensitive app, and [access for a few hours](application-owners.md) instead of for good. The security score names the apps where that is still open.
5. **It happened?** **Report lost** on the person's page locks the computer out for good and closes its apps. Then reset the person's sign-in.

## Log what people do in apps

Sign-ins, decisions and changes are always in the audit log. Two more logs are off until a super admin switches them on under **Settings → What is logged**. They say a lot about people: tell yours first, and ask the works council where that is needed.

- **Every request people make to apps:** who, app, method, path, status, size, duration and the reference that the app gets as `x-dnb-request-id`. Never what comes after the `?` of an address, and never what is sent or answered. An app that puts secrets into the path itself (`/reset/<token>`) shows them here. Look under **Audit log → Requests**, export them, or send them to your log system: add a destination and choose **Requests to apps**. They are kept for 30 days unless you say otherwise (1 to 365).
- **Who opens pages about people:** lists and pages of people, devices, sessions, guests, recordings, risk signals and access reviews, and searches in the logs. The audit log then has *Page about people opened*, with the page and what was searched for. The same page again within five minutes counts once.

The request log isn't protected by a chain of hashes like the audit log. If the database can't keep up, lines are dropped rather than apps slowed down, and the audit log says how many (*Request log incomplete*). Switching either log off, or keeping requests for less time, counts as loosening a protection: it needs a recent sign-in and alerts the administrators.

## Check it's really them before a reset

People who take over accounts often call the help desk, pretend to be an employee who "lost their phone", and ask for a reset. Several large breaches started this way (MGM Resorts, 2023). So DNB resets an authenticator app, or gives out a setup link, only after an **identity check**. When you click **Reset authenticator** or **MFA setup link**, choose one:

| Check | How it works | Use it when |
|---|---|---|
| **Approval on a device they still have** (strongest) | The person sees "Did you ask for this?" in their portal and confirms. Only a browser where they signed in with their authenticator app or passkey can confirm | They lost their phone but are still signed in on their laptop |
| **Code to their work email** | DNB emails a 6-digit code; the caller reads it back to you. Five wrong codes end the check | They can read their work email. Needs [a mail server](../operations.md#email-and-alerts). Not possible for 7 days after their address changed, nor for super and security admins where a second administrator approves risky changes |
| **A second administrator confirms** | You write how you checked (for example "ID checked in person"). A *different* administrator confirms it under **Users** | They have nothing left: a new joiner, or every device lost |

A check works once, only for the administrator who started it, and expires (15 minutes; 2 hours for a second administrator). No one can start a check for themselves or confirm their own.

If the person clicks **No, it wasn't me**, nothing is reset, their account gets a high risk signal and the security team is alerted (alert category "Account recovery, lost devices and unusual activity").

People can also recover by themselves (password, a code to their work email, and approval on another device where they are still signed in, if any). Not administrators: anyone with an admin role (app owners and auditors too) goes through this help-desk check, so that a password and a mailbox are never enough to reach the console.

**After every reset** (by you, or by the person through [self-service recovery](users.md#frequent-questions)):
- they are signed out everywhere, and get an email saying so;
- for 24 hours, apps marked **high** or **critical** stay closed to them (also for AI agents acting for them), and the same kind of reset can't be repeated. The other kind still can, once (a stolen account needs a new password and a new authenticator), and so can a new setup link. This protects them if someone else asked for the reset. Change the length (0 turns it off) under **Settings → Waiting period after a sign-in reset**, or end it early with **End now** on their user page.

