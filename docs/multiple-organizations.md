# Several organizations

One installation normally serves one organization. It can also serve several, such as subsidiaries or the customers of an IT service provider. Each has its own people, apps, rules, log and encryption key, and can't see the others.

The same tools help if **nobody can sign in as super admin any more**: go to [Recover access](#recover-access).

## Turn on the operator API

1. Create a token: `openssl rand -hex 32`.
2. Set it as `DNB_PLATFORM_TOKEN` in `.env` or in the Kubernetes secret, and start DNB with it: `docker compose up -d` (`restart` wouldn't read the new setting), or on Kubernetes `kubectl -n do-not-believe rollout restart deploy/dnb-api deploy/dnb-traffic`.

Whoever has this token controls every organization. Keep it in a password manager. If operators only work from your internal network, block `/platform/` at your proxy for everyone else.

The examples use:

```bash
export URL=https://access.example.com
export AUTH="Authorization: Bearer <your token>"
```

## Add an organization

```bash
curl -s -X POST $URL/platform/v1/tenants -H "$AUTH" -H 'content-type: application/json' -d '{
  "name": "Acme Corp", "slug": "acme", "adminEmail": "it@acme.example",
  "domains": ["acme.example"], "quotas": { "maxUsers": 1200, "requestsPerMinute": 60000 }
}'
```

The answer contains:
- `adminInviteUrl`: works once, for 72 hours. Send it to their administrator over a channel you trust.
- `loginUrl`: the sign-in page of this organization, `…/login?org=acme`.

**Email domains.** Once a domain is verified, people sign in with just their address. The administrator does this in the console. If you have checked the ownership yourself, add `"domainsVerified": true`. DNB then has no DNS record to check, so it doesn't notice if the domain lapses later: keep an eye on it yourself.

**Limits** (`quotas`, all optional): `maxUsers`, `maxApps`, `maxConnectors`, `maxDevices`, `requestsPerMinute`, `mbitPerSecond` (Mbit/s through one copy of DNB).

## Manage them

| To… | Call |
|---|---|
| see all, with the number of users, apps, connectors and devices | `GET /platform/v1/tenants` |
| change limits | `PATCH /platform/v1/tenants/<id>` with `{"quotas": {…}}` (limits you leave out stay as they are; `null` removes one) |
| suspend at once: everyone is signed out and every connection ends | `PATCH …/<id>` with `{"status":"suspended","reason":"…"}` |
| let them continue | `PATCH …/<id>` with `{"status":"active"}` |
| give them a new encryption key | `POST …/<id>/rotate-key` |

They see what you did in their own audit log, as *platform operator*. These calls show you numbers, never their data. The operator token can still invite an administrator into any organization (below), so guard it like the keys to all of them.

The state of the installation itself (backups, the running version, and those checks in the security score) is shown only to the super admins of the organization that runs it: the first one created, or the one named in [`DNB_OPERATOR_TENANT`](configuration.md). The other organizations' super admins don't see it.

## What the operator did

The installation has an audit log of its own: **Audit log → Installation**, for super admins of the organization that runs it. It holds

- every call of the operator API, also those that only read, with the address it came from,
- each run of the key and audit command-line tools, with the user name and computer,
- requests that were refused before DNB knew whose they are: sign-ins for unknown organizations, invalid connector, computer, agent and SCIM credentials, missing security tokens, and limits. Repeated ones are counted once a minute, so a flood can't fill the log.

It is protected like every audit log: append-only, hash-chained, anchored and archived with the others. The operator can still change the database itself, so stream it somewhere they can't reach: **Stream to your SIEM → Add destination → Which log: Installation**. From the command line, its name is `_installation`: `npm run audit -- verify _installation`.

## Recover access

No super admin can sign in? Invite a new one. If you haven't used the operator API before, first [turn it on](#turn-on-the-operator-api) (it needs a restart) and set `URL` and `AUTH` as shown there. Then:

```bash
curl -s $URL/platform/v1/tenants -H "$AUTH"                         # find the id
curl -s -X POST $URL/platform/v1/tenants/<id>/admin-invite -H "$AUTH" \
  -H 'content-type: application/json' -d '{"email":"you@example.com"}'
```

Use an address that has no active account there yet (someone locked out needs a second address, or an alias): an existing account is refused. Open the link in the answer.

## When an organization leaves

1. Let them export their audit log if they need it. After the next step they can't sign in any more.
2. Suspend it.
3. `POST /platform/v1/tenants/<id>/crypto-shred` with `{"confirmSlug":"acme"}` destroys its encryption keys. Its stored secrets can't be read from then on. **This can't be undone.** Older database backups still contain the keys, so they expire with those.

To let no operator do step 3 alone, set `DNB_PLATFORM_APPROVER_TOKEN` to a second random value and give it to someone else. The first request, with `DNB_PLATFORM_TOKEN`, then only asks for it. The keys are destroyed when the other person sends the same request with their token within 24 hours. (Whoever can change the server's settings can still get around this.)

How organizations are kept apart: [Architecture](architecture.md#several-organizations).
