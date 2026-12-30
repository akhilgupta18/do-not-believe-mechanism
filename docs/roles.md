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

## A second administrator for risky changes

With **Settings → A second administrator approves risky changes** switched on, these changes aren't made at once. They wait under **Approvals** until a different administrator agrees, for at most 7 days:

| Change | Who approves |
|---|---|
| Delete a policy that is in use, or change one that blocks or limits access | Another security or super admin |
| Lower the sensitivity of an app that is in use, or stop asking for a passkey each time | Another security or super admin |
| Open the address of a sensitive app as a second app that is less sensitive | Another security or super admin |
| Take somebody out of a group that a blocking policy names | Another security or super admin |
| Give someone the role *super admin* or *security admin*, or enable such an account again | Another super admin |
| Loosen a protection in Settings, including this one | Another super admin |
| Change which identity provider you trust, or what you believe it; also switching one on | Another super admin |
| Make an app eligible for emergency mode | Another super admin |

The approver sees what would change, line by line, and approves with a sign-in of the last 30 minutes. If the policy, person or setting was changed in the meantime, nothing happens and the change has to be asked for again. Making things stricter, disabling someone or taking a role away never waits.

One person with two accounts would get around it. So administrators can't be *invited* any more (invite them as a user, then give them the role), an administrator's sign-in can't be reset with an emailed code, and emergency accounts can't ask for or approve these changes.

It takes two super admins who can sign in; have three, in case one is away. If nobody is left who can approve, the operator switches it off from outside:

```bash
curl -s -X PATCH $URL/platform/v1/tenants/<id> -H "$AUTH" -H 'content-type: application/json' -d '{"fourEyes":false}'
```

`URL`, `AUTH` and how to find the id: [Several organizations](multiple-organizations.md#recover-access).

## In detail

"Read / change". A dash means no access.

| Area | Super admin | Security admin | App owner | Auditor |
|---|:-:|:-:|:-:|:-:|
| Users, groups | ✓ / ✓ | ✓ / ✓ | names only, to choose from / – | ✓ / – |
| Devices | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Applications | ✓ / ✓ | ✓ / ✓ | own apps / own apps | ✓ / – |
| Connectors | ✓ / ✓ | ✓ / ✓ | ✓ / – | ✓ / – |
| Policies | ✓ / ✓ | ✓ / ✓ | ✓ / may ask | ✓ / – |
| Access sessions, risk signals | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Recordings of SSH and database sessions, and watching them live | ✓ | ✓ | – | ✓ |
| Ending a running session, or letting one start that needs a watcher | ✓ | ✓ | – | – |
| Access requests | ✓ / ✓ | ✓ / ✓ | own apps | ✓ / – |
| Guests | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Access reviews (setting them to repeat: super admin) | ✓ / ✓ | ✓ / ✓ | own apps | ✓ / – |
| Approvals of risky changes | ✓ / ✓ | ✓ / some | – | ✓ / – |
| Audit log | ✓ | ✓ | own apps | ✓ |
| Identity providers, AI agents | ✓ / ✓ | ✓ / ✓ | – | ✓ / – |
| Settings | ✓ / ✓ | ✓ / – | – | ✓ / – |

**Settings** covers the sensitivity levels, device requirements, email domains, password sign-in, email and alerts, emergency accounts, encryption and updates.

Audit log: security admins and super admins can also add, pause and remove the places it is streamed to. Those of the [installation's own log](multiple-organizations.md#what-the-operator-did) only super admins of the organization that runs DNB can.

Some things need a super admin even outside Settings:
- adding an identity provider, or changing **which** one you trust (its address, client ID or certificate) or what it is trusted for: its email addresses, its second factor, who may sign up, guests only, and which claim holds the address or the way of signing in. A provider can sign people in to existing accounts, so this is the same power as changing their sign-in;
- marking an app as *eligible for emergency mode*. Turning the mode on during an outage is open to security admins.

The *operator*, who runs the server, isn't a role in the console. They can create a new super admin from outside: [Several organizations](multiple-organizations.md).
