# Roles and permissions

Everyone has the role *user*. Give others only to people who need them: **Users → person → Admin roles**.

| Role | For | In short |
|---|---|---|
| **User** | Everyone | Open apps in the portal |
| **App owner** | Teams that look after an app | Publish and edit their own apps, see who uses them, ask for access rules |
| **Auditor** | Compliance, internal control | See everything, change nothing |
| **Security admin** | Your security or IT team | Run the installation day to day: people, devices, apps, connectors, rules, AI agents |
| **Super admin** | Two or three people | Everything, including settings, email, emergency accounts and encryption |

Only a super admin can make someone a super admin, or disable, delete or sign out another one. Nobody can reset their own authenticator app as an administrator.

Keep at least two super admins, so that one can help the other.

## In detail

"Read / change". A dash means no access.

| Area | Super admin | Security admin | App owner | Auditor |
|---|:-:|:-:|:-:|:-:|
| Users, groups | ✓ / ✓ | ✓ / ✓ | ✓ / – | ✓ / – |
| Devices | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Applications | ✓ / ✓ | ✓ / ✓ | ✓ / own apps | ✓ / – |
| Connectors | ✓ / ✓ | ✓ / ✓ | ✓ / – | ✓ / – |
| Policies | ✓ / ✓ | ✓ / ✓ | ✓ / may ask | ✓ / – |
| Access sessions, risk signals | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Access requests | ✓ / ✓ | ✓ / ✓ | own apps | ✓ / – |
| Audit log | ✓ | ✓ | own apps | ✓ |
| Identity providers, AI agents | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Settings | ✓ / ✓ | ✓ / – | – | ✓ / – |

**Settings** covers the sensitivity levels, device requirements, email domains, password sign-in, email and alerts, emergency accounts, encryption and updates.

Audit log: security admins and super admins can also add, pause and remove the places it is streamed to.

Some things need a super admin even outside Settings:
- adding an identity provider, or changing **which** one you trust (its address, client ID or certificate) or whether its email addresses are trusted to link existing accounts. A provider can sign people in to existing accounts, so this is the same power as changing their sign-in;
- marking an app as *eligible for emergency mode*. Turning the mode on during an outage is open to security admins.

The *operator*, who runs the server, isn't a role in the console. They can create a new super admin from outside: [Several organizations](multiple-organizations.md).
