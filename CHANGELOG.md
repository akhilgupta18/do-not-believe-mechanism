# Changelog

What each version of Do Not Believe (DNB) adds, newest version first.

## 0.1.0

**This is a beta.** It passed its automated tests, but few people have used it with real sign-in providers and mail servers. Try it with a few people and unimportant apps first, and keep another way in. What it can't do yet is in [Limitations](docs/how-it-works.md#limitations). Please [report what goes wrong](https://github.com/akhilgupta18/do-not-believe-mechanism/issues); for security problems, see [SECURITY.md](SECURITY.md).

The first public version. The features are listed in the order they build on each other: first reaching an app, then who may open it and from which computer, then running DNB every day.

### 1. Reach private apps without a VPN
- **Connectors:** a small program in your network that only makes outgoing connections, so no port is opened to the internet. Each connector creates its own keys, and its certificate lasts 7 days and renews itself.
- **Websites** open in the browser through DNB, including web terminals and live updates (WebSockets). Each app is kept apart from the others: its pages can't send changes to another app or plant cookies for it.
- **Apps with a sign-in of their own** work: forms, the browser's password window, tokens, OpenID Connect and SAML. ([What to set](docs/guides/application-owners.md#apps-with-a-sign-in-of-their-own))
- **A connector can have a list of its own** of what it may reach. DNB can't change it, so not even somebody who takes over DNB gets further. ([How](docs/guides/connectors.md#give-it-a-list-of-its-own))
- **SSH, databases and other TCP services** open through a tunnel with `dnb connect`.
- **Isolated access**, for computers you don't manage: a website can be read, but nothing can be changed in it, and downloads (PDFs, archives, Office files, attachments) are refused.
- **The portal** shows people the apps they may open.

### 2. Servers, databases and clusters without keys and passwords
DNB can sign in to these itself, for each person and each connection. It is off until you set it up for an app.

- **SSH servers:** DNB signs in with a certificate that is valid for 5 minutes. The server's own log shows who it was. ([Guide](docs/guides/ssh-and-databases.md))
- **PostgreSQL, MySQL and MariaDB:** each connection gets a database user of its own, with the role you choose, and it is removed afterwards. When you publish a database, the console asks which kind it is.
- **Kubernetes:** people use `kubectl` under their own name, in the groups and namespaces you choose, and the cluster's own rules decide. Every request is in the audit log. Port forwarding, proxying and new service account tokens are refused, because they would lead past DNB. ([Guide](docs/guides/kubernetes.md))
- **In the browser:** a terminal for SSH servers and a page for SQL, in the portal, with nothing to install. The same rules and recordings hold as with the `dnb` program.
- **Services and CI jobs:** GitHub Actions, GitLab and Kubernetes say which job or program is calling, and DNB lets exactly that one in for minutes. No secret is stored. `dnb connect` can run a command in a job and closes the way afterwards. ([Guide](docs/guides/services.md))

### 3. Sign people in
- Single sign-on with OpenID Connect and SAML, with guides for Okta, Entra ID, Google Workspace and Keycloak.
- Accounts created and disabled automatically with SCIM.
- Passkeys and authenticator apps as a second factor, or the one your own provider asks for. If a provider requires one but doesn't report it (Google), an administrator can say so. Sensitive administrator actions ask for a fresh sign-in, and loosening a protection alerts the administrators.
- You choose which email domains may get new accounts. Domains you have verified as yours are checked again every day.
- People change their own password and recover a lost authenticator themselves. The help desk must confirm who is asking before it resets a sign-in, and sensitive apps then stay closed for a waiting period.
- **Guests:** invite people of other companies to a few apps. Someone here vouches for them, access ends by itself, and they only look unless you say otherwise. They sign in with a passkey or their own company's sign-in. ([Guide](docs/guides/administrator.md#guests))

### 4. Decide who may open what
- Rules in plain English, which you can try on a real person before you save them.
- Rules about countries: give DNB a country list, and it looks up by itself where a visitor's address belongs. ([How](docs/guides/policies.md#rules-about-countries))
- Two administrators change the same settings at once: the second one is told, and nothing is overwritten.
- Every refusal says why, and how to fix it.
- Someone who stops working is signed out after an hour, in the apps too. A page that is only open doesn't count as working.
- A changed rule or permission counts from the next request.
- **Access requests:** people ask for an app for a while, the owner or a security administrator approves, and the access ends by itself. A request nobody answers ends after two weeks.
- App owners ask for rules; the approver sees who asked and what would change.
- **Access reviews:** owners say who still needs their apps. What they or a security admin refuse ends at once (an admin's "no" is final for the owner), and what nobody confirms ends at the deadline. By hand or every few months, with a CSV file as evidence. ([Guide](docs/guides/administrator.md#access-reviews))
- **Passkey each time:** an app can ask for a passkey whenever it is opened, so a stolen browser session isn't enough. ([Guide](docs/guides/application-owners.md#ask-for-a-passkey-each-time))
- **A second administrator for risky changes:** deleting rules, making someone an administrator and loosening protections can wait until another administrator approves. Off until you switch it on in Settings. ([How](docs/roles.md#a-second-administrator-for-risky-changes))

### 5. Check the computer too
- **The device agent** for Linux, macOS and Windows registers a computer and keeps its certificate in the person's browsers up to date.
- **Deeper checks on Linux:** security updates, pending restarts, screen lock, administrators, AppArmor or SELinux, Secure Boot, required and forbidden software, known-bad files and new startup entries. All are off until you switch them on, and the agent answers only those rules. It never sends a list of software.
- A firewall or disk encryption that is switched off reaches DNB within about a minute, and so does one that is on again.
- **Every report is signed** with a key that the computer made itself, so a copied credential is useless.
- The agent can't be installed where others could replace it, and its Linux service has only the rights it needs.
- **Key in the security chip** (TPM, Secure Enclave): where a computer has one, that key never leaves the chip, so not even an administrator can copy it. On Windows without a chip, Windows keeps it and gives it to nobody. On Windows and Linux the browsers' key can be there, too. ([Guide](docs/guides/devices.md#keep-the-device-key-in-the-security-chip))
- **CrowdStrike Falcon and Microsoft Defender:** DNB reads their alerts and closes sensitive apps on a computer they warn about. ([Guide](docs/guides/devices.md#crowdstrike-falcon-and-microsoft-defender))
- **Intune and Jamf Pro:** DNB asks them which computers are the company's, whether they are in order and encrypted. ([Guide](docs/guides/devices.md#intune-and-jamf-pro))
- On Windows, the certificate reaches people's browsers without administrator rights.
- People can link several browsers on one computer.
- People report a lost or stolen device themselves, which locks it for good.

### 6. Give AI agents limited access
- Each agent has its own identity, limits and a kill switch.
- An agent's token works only together with the agent's own key (DPoP), so a copied token is useless. Example clients for Node.js and Python are included.
- **MCP gateway:** DNB stands in front of MCP servers and checks every message: which tools, which argument values, and read-only SQL. Agents see only the tools they may use.
- **AI agents ask first:** an agent that acts for someone can be made to ask before each change. The person sees the whole request in the portal, and only exactly that one goes through, once. ([Guide](docs/guides/ai-agents.md#ask-before-each-change))
- **Unusual behaviour of an agent:** DNB learns what each agent usually does. A new app, new kinds of changes or a flood of requests alert you, and can stop the agent. ([Guide](docs/guides/ai-agents.md#when-an-agent-does-something-unusual))

### 7. See what happens, and improve it
- An audit log of sign-ins, decisions and refused actions that shows if anyone has changed it.
- **Recordings:** terminals to play back, commands, and database statements, also of commands in Kubernetes containers. They are encrypted and deleted after 90 days, and every viewing is in the audit log. If a session can't be recorded, it ends. Tell your people before you record them.
- **Watch live, and stop:** see a running session about 2 seconds later, and end it at once.
- **Somebody has to watch:** for servers where nobody should work alone. A session starts only when a colleague watches it, and ends when they stop.
- **Unusual activity:** a sign-in that doesn't fit a person's own history (impossible travel, a new country, browser or time of day), or far more data than usual out of one app, raises a risk signal that ends by itself. **On by default**; the checks of countries and travel once a country list is set up. ([Guide](docs/guides/administrator.md#unusual-activity))
- **The operator's log:** operator API calls, the key and audit command-line tools, and refused requests that belong to no organization go into a log of their own (**Audit log → Installation**), protected against changes like the others. ([How](docs/multiple-organizations.md#what-the-operator-did))
- **More about what people do**, if you want it: every request to an app, and who opened pages about other people. Both are off until you switch them on. ([Guide](docs/guides/administrator.md#log-what-people-do-in-apps))
- **Security score:** what is really set up, with the next step for each gap, and a weekly report to the administrators. Past reports can be read in the console for 3 years.
- Ready-made rule packs that only make things stricter.
- **Nobody uses up what all share:** limits for requests, sign-in tries, bandwidth and downloads that nobody reads. ([Settings](docs/configuration.md))
- People see where they are signed in, and end what they don't recognize.
- Checked against [OWASP ASVS](docs/asvs.md), with what is still missing.
- **Against a taken-over computer:** one click for a passkey each time, stricter limits and a second administrator. ([Guide](docs/guides/administrator.md#prepare-for-a-taken-over-computer))
- Alerts by email, Slack and Teams. Email goes through your own mail server, or through Microsoft 365 or Google Workspace without a mailbox password. ([How](docs/operations.md#mail-without-a-password-microsoft-365-and-google))

### 8. Install it and keep it running
- `setup.sh` installs DNB on one server with Docker Compose. Helm charts and YAML files are there for Kubernetes, with Envoy Gateway in front.
- Terraform modules for Kubernetes, connectors and PostgreSQL on Amazon RDS. ([How](infra/terraform/README.md))
- **Without internet access:** one file with everything in it, and no question to the outside. ([Guide](docs/install-offline.md))
- A small gateway of its own for HTTPS on one server. It gets and renews certificates by itself, only for the console and your apps, or uses a certificate of your own. It has nothing in it that isn't needed.
- The master key can stay in HashiCorp Vault or AWS KMS. ([How](docs/operations.md#change-the-encryption-key))
- Encrypted, scheduled backups that are monitored and restored with one command. The server can write backups but not read them.
- Sealed emergency accounts for when single sign-on is down, emergency mode for critical apps, and a page for emergencies to print.
- An update check with signed release information, and a diagnostics file for support without secrets in it.
- **Two parts that don't take each other down:** signing in and the console on one side, the apps' traffic on the other. If one fails, the other goes on. ([How](docs/architecture.md#two-parts))
- Several organizations on one installation. The database itself keeps their data apart.
- **Down or blocked?** The portal shows when an app isn't answering, so people don't take an outage for a refusal.
- **The four packages explain themselves:** what each one is, what it needs and what it may do: [Packages](docs/packages.md).
- The device agent and the client for SSH and databases as ready-to-run programs for Linux, macOS and Windows, with checksums and a signed record of who built them. They have no Windows or Apple signature yet.
- **Protected releases:** a version comes only from a signed tag on the main branch, after tests on real Windows and macOS computers and an approval. ([What is protected, and what is missing](docs/release-security.md))

### 9. Open source
- Apache License 2.0, with a contribution guide, a code of conduct and issue templates.
- Four pages that lead from the first look to a running installation: understand it, try it, install it, set it up. One more shows how Okta, Keycloak, CrowdStrike and other tools fit in.
- **[Every feature, step by step](docs/flows.md):** who starts it, what happens and how it ends.
- Guides for each role: users, administrators, application owners and auditors.
- Automatic checks for every change: tests on real PostgreSQL and in the browser, the device agent on Linux, a dependency audit, image scans, CodeQL and SonarQube Cloud. The agent is also tested on Windows and macOS when a change concerns it, and before every release. A weekly check looks for new security holes in the gateway and the database image.
