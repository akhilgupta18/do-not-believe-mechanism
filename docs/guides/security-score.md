# Security score, packs and the weekly report

**Security score** (in the console's *Security* section) shows how well your organization is protected. Super admins, security administrators and auditors can see it.

## The score

Each check looks at what is really set up, never at what someone answered in a questionnaire. Each one says what it found, in numbers, and what to do next.

![The security score: each check, what it found and the next step](../images/security-score.png)

| Check | Looks at |
|---|---|
| Passkeys, second factor | Active people without a passkey; people who sign in with a password alone (single sign-on counts as a second factor) |
| Administrators with passkeys | Super and security admins without a passkey |
| Sensitivity guardrails | Whether they are enforced |
| Sensitive apps on company devices only | High and critical apps that a device the company doesn't manage can open |
| Sensitive apps only for those who need them | High and critical apps that a rule opens to everyone |
| Passkey each time for critical apps | Critical apps that open without a fresh touch of a passkey |
| A second administrator for risky changes | Whether one person alone can loosen protections |
| Healthy devices | Registered devices that are unhealthy |
| Risk signals looked at | High-risk signals open for more than a week |
| Unused accounts | Active accounts nobody signed in to for 90 days |
| Connectors | Groups serving apps with no working connector, or only one |
| Alerts, single sign-on, emergency access, audit streaming | Whether they are set up |
| Endpoint protection reports to DNB | Whether CrowdStrike, Defender or a webhook is connected and was heard of in the last week |
| AI agent tokens | Agents that accept tokens without proof of their key (DPoP) |
| Database backups, running version | Only for super admins of the organization that runs DNB: failing or missing backups, a version with known vulnerabilities |

A check that is partly met gets partial credit; the score is out of 100, with a grade from A to F. The checks with the most to gain come first.

## Security packs

A pack sets requirements for a whole organization in one click:

- **Small company baseline**: a second factor for every app, a registered device for medium apps, a healthy one for high apps, and a passkey and company-managed healthy device for critical apps. Computers are asked for security updates and a screen lock (warnings).
- **Strict for finance apps**: high and critical apps need a passkey or security key, a company-managed healthy computer and a low risk score; missing updates or screen lock make a computer unhealthy. After a sign-in was reset, high and critical apps wait 48 hours.
- **Against a taken-over computer**: high and critical apps ask for a passkey each time they are opened and close when the risk rises, and risky changes by one administrator wait for a second one. That part needs two super admins who can sign in: until then the pack says *One part is missing*. High apps need a healthy computer, critical ones a company-managed healthy one; missing security updates make a computer unhealthy, unapproved administrator accounts and a missing Secure Boot are warnings. After a sign-in was reset, high and critical apps wait 48 hours.

The checks of updates, screen lock, administrator accounts and Secure Boot run on Linux only so far ([Devices](devices.md#deeper-checks)).

A pack **only ever adds requirements**. Each value is compared with yours, and the stricter one wins, so a pack never undoes something you made stricter and never gives anyone access. Before you apply it, **Review and apply** lists every change and warns about people who don't meet the new requirements yet, for example *"2 critical apps will need a passkey or security key, and 4 people have none yet."* Applying one needs a super admin and is audited (`security.pack_applied`). Applying the same pack again changes nothing.

## The weekly report

Every week the super and security admins get an email with:

- the score, the change since last week and the three next steps;
- device compliance (healthy, warnings, unhealthy, not checked in);
- people with open risk signals;
- apps nobody opened in 30 days, and accounts unused for 90 days;
- temporary access approved, denied and waiting;
- what each AI agent did (requests and refusals, also of tools on MCP servers).

Long lists are cut, and say how many more there are.

Choose the day and time under **Weekly report**. You choose them in your own time; DNB keeps them in UTC, so the report goes out at the same moment wherever your administrators are. The copy for super admins of the organization that runs DNB also covers backups and the running version. **Send now** sends the last 7 days at once. The schedule and **Send now** are for super admins.

Past reports are kept for 3 years, then deleted, also when email isn't set up (they are then kept but not sent). **View** opens one with the same text as the email, without the lines about backups and the running version. The list shows 50 at a time; **Next** goes to the older ones.
