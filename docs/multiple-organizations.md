# Several organizations

One installation normally serves one organization. It can also serve several, such as subsidiaries or the customers of an IT service provider. Each has its own people, apps, rules, log and encryption key, and can't see the others.

The same tools help if **nobody can sign in as super admin any more**: go to [Recover access](#recover-access).

## Turn on the operator API

1. Create a token: `openssl rand -hex 32`.
2. Set it as `DNB_PLATFORM_TOKEN` in `.env` or in the Kubernetes secret, and restart.

Whoever has this token controls every organization. Keep it in a password manager. If operators only work from your internal network, block `/platform/` at your proxy for everyone else.

The examples use:

```bash
export URL=https://access.example.com
export AUTH="Authorization: Bearer <your token>"
```

## Add an organization

```bash
curl -s -X POST $URL/platform/v1/tenants -H "$AUTH" -H 'content-type: application/json' -d '{
  "name": "Acme Corp", "slug": "acme", "adminEmail": "it@acme.com",
  "domains": ["acme.com"], "quotas": { "maxUsers": 1200, "requestsPerMinute": 60000 }
}'
```

The answer contains:
- `adminInviteUrl`: works once, for 72 hours. Send it to their administrator over a channel you trust.
- `loginUrl`: the sign-in page of this organization, `…/login?org=acme`.

**Email domains.** Once a domain is verified, people sign in with just their address. The administrator does this in the console. If you have checked the ownership yourself, add `"domainsVerified": true`.

**Limits** (`quotas`, all optional): `maxUsers`, `maxApps`, `maxConnectors`, `maxDevices`, `requestsPerMinute`.

## Manage them

| To… | Call |
|---|---|
| see all, with the number of users, apps, connectors and devices | `GET /platform/v1/tenants` |
| change limits | `PATCH /platform/v1/tenants/<id>` with `{"quotas": {…}}` |
| suspend at once: everyone is signed out and every connection ends | `PATCH …/<id>` with `{"status":"suspended","reason":"…"}` |
| let them continue | `PATCH …/<id>` with `{"status":"active"}` |
| give them a new encryption key | `POST …/<id>/rotate-key` |

They see what you did in their own audit log, as *platform operator*. You see numbers, never their data.

## Recover access

No super admin can sign in? Invite a new one:

```bash
curl -s $URL/platform/v1/tenants -H "$AUTH"                         # find the id
curl -s -X POST $URL/platform/v1/tenants/<id>/admin-invite -H "$AUTH" \
  -H 'content-type: application/json' -d '{"email":"you@example.com"}'
```

Open the link in the answer.

## When an organization leaves

1. Let them export their audit log if they need it. After the next step they can't sign in any more.
2. Suspend it.
3. `POST /platform/v1/tenants/<id>/crypto-shred` with `{"confirmSlug":"acme"}` destroys its encryption keys. Its stored secrets can't be read from then on. **This can't be undone.** Older database backups still contain the keys, so they expire with those.

How organizations are kept apart: [Architecture](architecture.md#several-organizations).
