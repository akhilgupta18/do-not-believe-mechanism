# Changelog

What each version of Do Not Believe (DNB) adds, newest version first.

## 0.1.0

**This is a beta.** It passed its automated tests, but few people have used it with real sign-in providers and mail servers. Try it with a few people and unimportant apps first, and keep another way in. Please [report what goes wrong](https://github.com/akhilgupta18/do-not-believe-mechanism/issues); for security problems, see [SECURITY.md](SECURITY.md).

The first public version. The features are listed in the order they build on each other: first reaching an app, then who may open it and from which computer, then running DNB every day.

### 1. Reach private apps without a VPN
- **Connectors:** a small program in your network that only makes outgoing connections, so no port is opened to the internet. Each connector creates its own keys, and its certificate lasts 7 days and renews itself.
- **Websites** open in the browser through DNB, including web terminals and live updates (WebSockets). Each app is kept apart from the others: its pages can't send changes to another app or plant cookies for it.
- **SSH, databases and other TCP services** open through a tunnel with `dnb connect`.
- **Isolated access**, for computers you don't manage: a website can be read, but nothing can be changed in it and no files can be downloaded.
- **The portal** shows people the apps they may open.

### 2. Sign people in
- Single sign-on with OpenID Connect and SAML, with guides for Okta, Entra ID, Google Workspace and Keycloak.
- Accounts created and disabled automatically with SCIM.
- Passkeys and authenticator apps as a second factor, or the one your own provider asks for. If a provider requires one but doesn't report it (Google), an administrator can say so. Sensitive administrator actions ask for a fresh sign-in, and loosening a protection alerts the administrators.
- You choose which email domains may get new accounts. Domains you have verified as yours are checked again every day.
- People change their own password and recover a lost authenticator themselves. The help desk must confirm who is asking before it resets a sign-in, and sensitive apps then stay closed for a waiting period.

### 3. Decide who may open what
- Rules in plain English, which you can try on a real person before you save them.
- Every refusal says why, and how to fix it.
- Someone who stops working is signed out after an hour, in the apps too. A page that is only open doesn't count as working.
- A changed rule or permission counts from the next request.
- **Access requests:** people ask for an app for a while, the owner or a security administrator approves, and the access ends by itself. A request nobody answers ends after two weeks.
- App owners ask for rules; the approver sees who asked and what would change.

### 4. Check the computer too
- **The device agent** for Linux, macOS and Windows registers a computer and keeps its certificate in the person's browsers up to date.
- **Deeper checks on Linux:** security updates, pending restarts, screen lock, administrators, AppArmor or SELinux, Secure Boot, required and forbidden software, known-bad files and new startup entries. All are off until you switch them on, and the agent answers only those rules. It never sends a list of software.
- On Windows, the certificate reaches people's browsers without administrator rights.
- People can link several browsers on one computer.
- People report a lost or stolen device themselves, which locks it for good.

### 5. Give AI agents limited access
- Each agent has its own identity, limits and a kill switch.
- An agent's token works only together with the agent's own key (DPoP), so a copied token is useless. Example clients for Node.js and Python are included.
- **MCP gateway:** DNB stands in front of MCP servers and checks every message: which tools, which argument values, and read-only SQL. Agents see only the tools they may use.

### 6. See what happens, and improve it
- An audit log of sign-ins, decisions and refused actions that shows if anyone has changed it.
- **Security score:** what is really set up, with the next step for each gap, and a weekly report to the administrators.
- Ready-made rule packs that only make things stricter.
- Alerts by email (through your own mail server), Slack and Teams.

### 7. Install it and keep it running
- `setup.sh` installs DNB on one server with Docker Compose. Helm charts and YAML files are there for Kubernetes, with Envoy Gateway in front.
- A small gateway of its own for HTTPS on one server. It gets and renews certificates by itself, only for the console and your apps, and has nothing in it that isn't needed.
- Encrypted, scheduled backups that are monitored and restored with one command. The server can write backups but not read them.
- Sealed emergency accounts for when single sign-on is down, emergency mode for critical apps, and a page for emergencies to print.
- An update check with signed release information, and a diagnostics file for support without secrets in it.
- Several organizations on one installation. The database itself keeps their data apart.
- The device agent and the client for SSH and databases as ready-to-run programs for Linux, macOS and Windows, with checksums.

### 8. Open source
- Apache License 2.0, with a contribution guide, a code of conduct and issue templates.
- Four pages that lead from the first look to a running installation: understand it, try it, install it, set it up. One more shows how Okta, Keycloak, CrowdStrike and other tools fit in.
- Guides for each role: users, administrators, application owners and auditors.
- Automatic checks for every change: tests on real PostgreSQL and in the browser, a dependency audit, image scans and SonarQube Cloud. A weekly check looks for new security holes in the gateway and the database image.
