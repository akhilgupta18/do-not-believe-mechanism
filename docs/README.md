# Documentation

New here? Follow these four pages in order. Everything else is for looking things up.

1. **[Understand it](how-it-works.md)** (5 minutes)
2. **[Try it](demo-walkthrough.md)** on your own computer (10 minutes)
3. **[Install it](install.md)** on one server (20 minutes), [on Kubernetes](install-kubernetes.md), or [without internet access](install-offline.md)
4. **[Set it up](guides/administrator.md)**, from your own account to the first app

Looking for a certain feature? **[Every feature, step by step](flows.md)** shows what each one does, who starts it and how it ends.

## I want to open my apps

**[User guide](guides/users.md)**: sign in, register your computer, open websites, SSH and databases, and what to do when access is refused. You can send this page to your staff.

## I'm setting it up

| To… | Read |
|---|---|
| know what Okta, Keycloak, CrowdStrike or Intune do for DNB | [How everything fits together](how-it-fits-together.md), and [products to choose from](what-you-need.md) |
| let people sign in with Okta, Entra ID, Google or another provider, and create accounts automatically | [Single sign-on](guides/single-sign-on.md) |
| reach the apps in a network | [Connectors](guides/connectors.md) |
| decide who may open what | [Writing policies](guides/policies.md) |
| check computers: install the agent, connect device management | [Devices](guides/devices.md) |
| give someone administrator rights | [Roles and permissions](roles.md) |
| let people use SSH servers and databases without keys and passwords, also in the browser, record what they do and watch it live | [SSH and databases](guides/ssh-and-databases.md) |
| let CI jobs and programs in without a stored secret | [Services and CI jobs](guides/services.md) |
| let people use `kubectl` under their own name, without a key of the cluster | [Kubernetes](guides/kubernetes.md) |
| let AI agents or scripts use your apps, and decide which tools of an MCP server they may call | [AI agents](guides/ai-agents.md) |
| give people of another company access to a few apps for a while | [Guests](guides/administrator.md#guests) |
| find out who still needs their access | [Access reviews](guides/administrator.md#access-reviews) |
| ask for a passkey each time an app is opened | [Passkey each time](guides/application-owners.md#ask-for-a-passkey-each-time) |
| have a second administrator agree to risky changes | [Four eyes](roles.md#a-second-administrator-for-risky-changes) |
| give access for a few hours instead of for good | [Access for a while](guides/application-owners.md#3-ask-for-access-rules) |
| limit the damage if somebody takes over a computer | [Prepare for a taken-over computer](guides/administrator.md#prepare-for-a-taken-over-computer) |
| notice stolen accounts and mass downloads | [Unusual activity](guides/administrator.md#unusual-activity) |
| see how well you are protected, apply a baseline in one click, get a weekly report | [Security score](guides/security-score.md) |

## I look after an app, or check on others

- **[Application owner guide](guides/application-owners.md)**: publish your app, ask for access rules, let people ask for it for a while, and know in your app who is calling.
- **[Auditor guide](guides/auditors.md)**: answer "who had access to what, and why?"

## I keep it running

| To… | Read |
|---|---|
| fix a problem | [Troubleshooting](troubleshooting.md) |
| handle an emergency now: outage, single sign-on down, stolen account | [Emergencies](outage.md) |
| back up, restore, upgrade, monitor, rotate keys | [Operations](operations.md) |
| look up a setting | [Configuration](configuration.md) |
| know what each of the four container images is and needs | [Packages](packages.md) |
| run several organizations on one installation | [Several organizations](multiple-organizations.md) |

## I want to know how it's built

| | |
|---|---|
| [Architecture](architecture.md) | The parts, how a request travels, data, scaling, and why it is built this way |
| [Threat model](threat-model.md) | Attacks we considered, what stops them, and what remains |
| [How a release is protected](release-security.md) | Who can publish a version, which keys there are, and what is still missing |
| [Checked against OWASP ASVS](asvs.md) | What DNB fulfils of a public list of security requirements, and what not |
| [Policy reference](policy-model.md) | Every field of a policy and exactly how a decision is made |
| [Connector protocol](connector-model.md) | What travels between a connector and DNB |
| [API reference](api.md) | The endpoints of the console and the portal. Your installation also serves interactive docs at `/api/docs` (that page loads its viewer from cdn.jsdelivr.net, so it needs internet access) |
| [Performance](perf/baseline.md) | Measurements and how to repeat them |
| [Development](development/README.md) | Working on the code and running the tests |
| [Changelog](../CHANGELOG.md) | What each version adds |
