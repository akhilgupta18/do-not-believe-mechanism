# Application owner guide

You look after one or more apps: you publish them, see who uses them, and ask for access rules. An administrator gives you the role *app owner*.

## 1. Publish your app

**Applications → Register application.** The wizard asks for:

- **Type:** a website, SSH, database, Kubernetes or another TCP service.
- **Internal address:** name and port as seen from the *connector*, such as `gitlab.corp.internal:443`. Ask your administrator if you don't know where the connector runs.
- **Sensitivity:** be honest. It sets minimum requirements for everyone. [What each level requires](../how-it-works.md#the-ideas-behind-the-rules).
- **Connector group:** the network your app is in.

Click **Test connectivity**. If it fails, the connector can't resolve the name or reach the port. Then publish.

If your organization has a general rule, such as *everyone may open all low-sensitivity apps*, publishing would open your app at once. Then a security administrator has to publish it, or approve a rule for your app first ([step 3](#3-ask-for-access-rules)).

A web app gets its own address, such as `https://gitlab.apps.example.com`. People find it in the portal.

Once the app is live, only a security administrator can change its address, connector group, type and sensitivity. This stops an approved app from being pointed at something else.

## 2. See who uses it

On the app's page:
- **Who has access** lists everyone your rules allow.
- **Access log** shows who opened it, who was refused, and why.
- **Connector health** tells you whether it can be reached.

## 3. Ask for access rules

On the app's page, request a policy. Describe it in a sentence, such as *Allow Support to access Tickets with MFA*. A security administrator approves or rejects it. [How to write one](policies.md).

## 4. Know who is calling, in your app

For web apps, DNB adds headers that say who the person is. Your app can use them instead of its own login. **Check the signature first**, otherwise anyone who reaches the app directly could write these headers themselves.

| Header | Contains |
|---|---|
| `X-DNB-User-Email`, `X-DNB-User-Id` | The person. Characters outside ASCII are percent-encoded |
| `X-DNB-User-Name` | Their name, percent-encoded |
| `X-DNB-Group-Ids`, `X-DNB-Groups` | Their groups, separated by commas. Decide rights by the **ids**: names can change. Names are percent-encoded; decode each after splitting |
| `X-DNB-Principal-Type` | `user`, or `agent` for software ([AI agents](ai-agents.md)) |
| `X-DNB-Agent-Id`, `X-DNB-Agent-Name` | The agent, if it is one |
| `X-DNB-Auth-Strength` | How they signed in: `password`, `mfa`, `phishing_resistant` or `agent` |
| `X-DNB-Access` | What was granted, such as `ALLOW` or `ALLOW_READ_ONLY` |
| `X-DNB-Session`, `X-DNB-Request-Id` | To find the request in DNB's audit log |
| `X-DNB-Timestamp`, `X-DNB-Content-SHA256`, `X-DNB-Header-Version`, `X-DNB-Signature` | For the check |

The secret for the check is shown **once**, when you use **Rotate signing secret** on the app's page. Rotate it again if it leaks or the owner changes.

### Check in Node.js

```js
import { createHmac, createHash, timingSafeEqual } from 'node:crypto';

/** Returns who is calling, or null. `rawBody` is the body exactly as received. */
export function verifyDnb(req, rawBody, secret) {
  const h = (k) => req.headers[k] ?? '';
  if (h('x-dnb-header-version') !== '2') return null;
  if (Math.abs(Date.now() / 1000 - Number(h('x-dnb-timestamp'))) > 60) return null;      // too old
  const bodySha = h('x-dnb-content-sha256');
  if (bodySha !== 'UNSIGNED-PAYLOAD' && bodySha !== createHash('sha256').update(rawBody ?? '').digest('hex')) return null;
  const canonical = [h('x-dnb-timestamp'), h('x-dnb-user-id'), h('x-dnb-user-email'), h('x-dnb-group-ids'), h('x-dnb-groups'),
    h('x-dnb-auth-strength'), h('x-dnb-access'), h('x-dnb-session'), req.method, req.url /* as received, with the query */, bodySha,
    h('x-dnb-principal-type'), h('x-dnb-agent-id')].join('\n');
  const expected = 'v2=' + createHmac('sha256', secret).update(canonical).digest('hex');
  const got = Buffer.from(h('x-dnb-signature'));
  if (got.length !== expected.length || !timingSafeEqual(got, Buffer.from(expected))) return null;
  return {
    principal: h('x-dnb-principal-type'), userId: h('x-dnb-user-id'), email: h('x-dnb-user-email'),
    groupIds: h('x-dnb-group-ids').split(',').filter(Boolean),
    groups: h('x-dnb-groups').split(',').filter(Boolean).map(decodeURIComponent),
    agentId: h('x-dnb-agent-id') || null, access: h('x-dnb-access'),
  };
}
```

### Check in Python (Flask)

```python
import hashlib, hmac, time
from urllib.parse import unquote

def verify_dnb(request, secret: bytes):
    """Returns who is calling, or None."""
    h = lambda k: request.headers.get(k, '')
    if h('X-DNB-Header-Version') != '2' or abs(time.time() - float(h('X-DNB-Timestamp') or 0)) > 60:
        return None
    body_sha = h('X-DNB-Content-SHA256')
    if body_sha != 'UNSIGNED-PAYLOAD' and body_sha != hashlib.sha256(request.get_data()).hexdigest():
        return None
    raw_target = request.environ.get('RAW_URI') or request.full_path.rstrip('?')
    canonical = '\n'.join([h('X-DNB-Timestamp'), h('X-DNB-User-Id'), h('X-DNB-User-Email'), h('X-DNB-Group-Ids'),
        h('X-DNB-Groups'), h('X-DNB-Auth-Strength'), h('X-DNB-Access'), h('X-DNB-Session'), request.method,
        raw_target, body_sha, h('X-DNB-Principal-Type'), h('X-DNB-Agent-Id')])
    expected = 'v2=' + hmac.new(secret, canonical.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, h('X-DNB-Signature')):
        return None
    return {'email': h('X-DNB-User-Email'), 'group_ids': [g for g in h('X-DNB-Group-Ids').split(',') if g],
            'groups': [unquote(g) for g in h('X-DNB-Groups').split(',') if g]}
```

Bodies over 1 MiB aren't covered by the signature. Their hash is `UNSIGNED-PAYLOAD`.

### Other things your app will notice

- Requests arrive from the connector's address.
- DNB removes its own cookies and any `X-DNB-*`, `Authorization` and `X-Forwarded-*` headers sent by the browser.
- Uploads are limited to 1 GiB, unless your administrator changed that. Downloads aren't limited.
- If your app sends nothing for 2 minutes, the request ends with an error.

## 5. Retire it

**Decommission app** on the app's page. Open sessions end, and it disappears from the portal.
