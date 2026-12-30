# Application owner guide

You look after one or more apps: you publish them, see who uses them, and ask for access rules. An administrator gives you the role *app owner*.

## 1. Publish your app

**My applications → Register application.** The wizard asks for:

- **Type:** a website, SSH, database, Kubernetes or another TCP service. For [SSH and databases](ssh-and-databases.md) and [Kubernetes](kubernetes.md), DNB can sign people in itself, so they need no key or password.
- **Internal address:** name and port as seen from the *connector*, such as `gitlab.corp.internal:443`. Ask your administrator if you don't know where the connector runs.
- **Connection:** HTTPS, or plain HTTP if the app has no certificate inside your network. People always connect over HTTPS.
- **Sensitivity:** be honest. It sets minimum requirements for everyone. [What each level requires](../how-it-works.md#the-ideas-behind-the-rules).
- **Connector group:** the network your app is in. If there is none yet, save the app as a draft and ask an administrator to create one; then choose it under **Edit** and publish.

Then [ask for a rule](#3-ask-for-access-rules) and publish. **Test connectivity** works for you once a security administrator has approved a rule for the app, or has published it with access requests on (before that, nobody else has looked at the address). If it fails, the connector can't resolve the name or reach the port. If you change the address while your request is waiting, the request is withdrawn: ask again.

**WebSockets** (live updates, web terminals) work without any setting. Four things to know:

- Only the app's own pages can open them, not pages of another site or another app.
- They need full access. DNB can't tell reading from changing inside a WebSocket, so people with read-only access can't open one. Most apps then fall back to ordinary requests.
- They close after an hour at the latest, like everything in an opened app ([other things to know](#other-things-your-app-will-notice)). Most apps connect again by themselves.
- Many apps accept WebSockets only from their own public address. If live updates fail, set that address in the app (in Grafana `root_url`, in GitLab `external_url`) to `https://<name>.<apps domain>`.

If your organization has a general rule, such as *everyone may open all low-sensitivity apps*, publishing would open your app at once. Then a security administrator has to publish it, or approve a rule for your app first ([step 3](#3-ask-for-access-rules)). The same if you switched [access requests](#3-ask-for-access-rules) on, because you would approve those alone.

A web app gets its own address, such as `https://gitlab.apps.example.com`. People find it in the portal.

Once the app is live, only a security administrator can change its address, connector group, type and sensitivity. This stops an approved app from being pointed at something else.

### Apps with a sign-in of their own

Many apps ask people to sign in once more, often with the same provider as DNB. In the app and at the provider, use the app's public address (`https://<name>.<apps domain>`).

| How the app signs people in | What to do in DNB |
|---|---|
| A form, the browser's password window (HTTP Basic), a token of the page | Nothing |
| OpenID Connect that comes back with a redirect | Nothing |
| **SAML**, or OpenID Connect with `form_post` (common with Microsoft Entra ID) | Enter where the answer arrives: **Edit → Sign-in addresses** |
| Windows sign-in (Kerberos, NTLM) | It doesn't work through DNB: choose another way |

A **sign-in address** is the part after the name, exactly as the provider has it: `/saml/acs` for `https://crm.apps.example.com/saml/acs`. Providers call it *Assertion Consumer Service URL*, *Reply URL* or *Redirect URI*. For signing out by SAML post, add that address as well. Up to five, one per line.

What happens there: the provider's page posts the answer, the browser passes it on once more from your app's own address, and your app receives it as an ordinary request of this person. DNB lets through only the fields of these standards, keeps nothing, and refuses everything else from other sites.

- People start in the portal or at the app's address. If nobody has opened the app yet and the provider sends them straight to it, DNB opens the app from its beginning, and it asks the provider again.
- With read-only access, people can't sign in to such an app: an answer is a `POST`, as a sign-in form is.
- Your app must check the answer as always (signature, and that it asked for it: `InResponseTo`, `state`). DNB doesn't look inside.
- Once the app is live, only a security administrator adds an address. You can remove one.

## 2. See who uses it

On the app's page:
- **Who has access** lists everyone your rules allow.
- **Access log** shows who opened it, who was refused, and why.
- The badge below its name (*Reachable*, for example) tells you whether it answers, and **Connector group** whether its connectors are healthy.

## 3. Ask for access rules

On the app's page, request a policy. Describe it in a sentence, such as *Allow Support to access Tickets with MFA*. A security administrator approves or rejects it. [How to write one](policies.md).

**Access for a while (just in time).** For people who need the app now and then, turn on **Access requests** on the app's page and choose the longest time anyone can ask for (8 hours unless you change it). People then ask from the portal with a reason and a duration. Once the app is live, a security administrator switches requests on and allows a longer time; you can still switch them off or shorten the time.

![Requests waiting for a decision](../images/access-requests.png)

- You get an email for each request, if email is set up (the reason is in the console, not in the email: links in it can't pass as the organization's own); security administrators get it as an alert (Settings → Alerts, **Approval requests**). Decide under **Access requests**.
- Approving needs a sign-in with your authenticator app or a passkey in the last 30 minutes. Otherwise DNB asks you to sign in again.
- Approve for the time asked, or less, with a note if you like. Nobody can approve their own request. You approve alone for up to 8 hours; requests for **high** and **critical** apps need a security administrator. An approval stays within the app's settings at that moment: requests switched off since, or a shorter longest time, apply.
- Access ends by itself: new requests to the app are refused from that second, and open sessions and connections end within about half a minute. **End now** ends it early.
- An approval only says *who* may open the app. The person still has to meet what the app's rules ask of people with regular access (sign-in, device, country, hours), as they are at that moment, and the organization's guardrails. The approval window shows these requirements. If several rules lead to the app, meeting one is enough; if one of them covers the person, it is that one. Temporary access can't be passed on to an AI agent.
- Everything is in the audit log: the request with its reason, the decision, and the end.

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
| `X-DNB-Session`, `X-DNB-Request-Id` | To find the request under **Audit log → Requests**, if your organization logs them; for AI agents in the audit log itself |
| `X-DNB-Timestamp`, `X-DNB-Content-SHA256`, `X-DNB-Header-Version`, `X-DNB-Signature` | For the check: the signature covers every identity header, the method, the path, the body's hash, the request id and the names |

The secret for the check is shown **once** when you register the app, and again (a new one) when you use **Rotate signing secret** on the app's page. Rotate it again if it leaks or the owner changes.

### Check in Node.js

```js
import { createHmac, createHash, timingSafeEqual } from 'node:crypto';

/** Returns who is calling, or null. `rawBody` is the body exactly as received. */
export function verifyDnb(req, rawBody, secret) {
  const h = (k) => req.headers[k] ?? '';
  if (h('x-dnb-header-version') !== '1') return null;
  if (Math.abs(Date.now() / 1000 - Number(h('x-dnb-timestamp'))) > 60) return null;      // too old
  const bodySha = h('x-dnb-content-sha256');
  if (bodySha !== 'UNSIGNED-PAYLOAD' && bodySha !== createHash('sha256').update(rawBody ?? '').digest('hex')) return null;
  const canonical = [h('x-dnb-timestamp'), h('x-dnb-user-id'), h('x-dnb-user-email'), h('x-dnb-group-ids'), h('x-dnb-groups'),
    h('x-dnb-auth-strength'), h('x-dnb-access'), h('x-dnb-session'), req.method, req.url /* as received, with the query */, bodySha,
    h('x-dnb-principal-type'), h('x-dnb-agent-id'), h('x-dnb-request-id'), h('x-dnb-user-name'), h('x-dnb-agent-name') /* names percent-encoded */].join('\n');
  const expected = 'v1=' + createHmac('sha256', secret).update(canonical).digest('hex');
  const got = Buffer.from(h('x-dnb-signature'));
  if (got.length !== expected.length || !timingSafeEqual(got, Buffer.from(expected))) return null;
  return {
    principal: h('x-dnb-principal-type'), userId: h('x-dnb-user-id'), email: h('x-dnb-user-email'),
    groupIds: h('x-dnb-group-ids').split(',').filter(Boolean),
    groups: h('x-dnb-groups').split(',').filter(Boolean).map(decodeURIComponent),
    name: decodeURIComponent(h('x-dnb-user-name')), agentId: h('x-dnb-agent-id') || null, access: h('x-dnb-access'),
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
    if h('X-DNB-Header-Version') != '1' or abs(time.time() - float(h('X-DNB-Timestamp') or 0)) > 60:
        return None
    body_sha = h('X-DNB-Content-SHA256')
    if body_sha != 'UNSIGNED-PAYLOAD' and body_sha != hashlib.sha256(request.get_data()).hexdigest():
        return None
    raw_target = request.environ.get('RAW_URI') or request.full_path.rstrip('?')
    canonical = '\n'.join([h('X-DNB-Timestamp'), h('X-DNB-User-Id'), h('X-DNB-User-Email'), h('X-DNB-Group-Ids'),
        h('X-DNB-Groups'), h('X-DNB-Auth-Strength'), h('X-DNB-Access'), h('X-DNB-Session'), request.method,
        raw_target, body_sha, h('X-DNB-Principal-Type'), h('X-DNB-Agent-Id'),
        h('X-DNB-Request-Id'), h('X-DNB-User-Name'), h('X-DNB-Agent-Name')])
    expected = 'v1=' + hmac.new(secret, canonical.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, h('X-DNB-Signature')):
        return None
    return {'email': h('X-DNB-User-Email'), 'group_ids': [g for g in h('X-DNB-Group-Ids').split(',') if g],
            'groups': [unquote(g) for g in h('X-DNB-Groups').split(',') if g]}
```

Bodies over 1 MiB aren't covered by the signature. Their hash is `UNSIGNED-PAYLOAD`: refuse it on endpoints where a changed body would matter (for example a payment), so large writes there are not possible through a connector you don't trust.

### Other things your app will notice

- Requests arrive from the connector's address.
- DNB removes its own cookies and any `X-DNB-*` and `X-Forwarded-*` headers sent by the browser. An `Authorization` header goes on to your app, except for DNB's own tokens and Windows sign-in (Negotiate, NTLM). It proves nothing about DNB: who the person is, say the signed headers.
- Changes (`POST`, `PUT`, `DELETE`…) must come from your app's own pages. A form or script on another app or site is refused, because every app shares the apps domain and the browser would otherwise send your app's cookie along. The one exception are the [sign-in addresses](#apps-with-a-sign-in-of-their-own) you name.
- WebDAV methods (`PROPFIND`, `MKCOL`, `MOVE`…) are not passed on.
- On HTTPS, the cookies your app sets with `HttpOnly` are kept in the browser under another name (`__Host-h.<name>`), so another app can't plant a cookie of that name for the whole apps domain. DNB remembers the names, so this also holds for someone who opens your app for the first time (not before your app has set the cookie once, for anybody). Your app sees its own names as always, each on its own path. All the same, start a new session when someone signs in.
- Software ([agents](ai-agents.md)) may not ask for another method in the body (`_method=DELETE`) or in a header: their rules name methods.
- Uploads are limited to 1 GiB, unless your administrator changed that. Downloads have no size limit.
- An opened app stays open for an hour, unless your administrator set another time (`ACCESS_SESSION_MINUTES`). What is still running then is cut off: a download, an upload or a WebSocket. For downloads that take longer, let your app offer resuming, or smaller parts.
- If your app sends nothing for 2 minutes, the request ends with an error.

## 5. Retire it

**Decommission app** on the app's page. Open sessions end, and it disappears from the portal.

## Ask for a passkey each time

For an app where a mistake or a thief would be costly, switch on **Passkey each time** on its page. Whoever opens it then touches their security key, or uses their fingerprint, face or device PIN, at that moment. A copied browser session is not enough.

- People need a passkey first: **Portal → Security → Add a passkey**. Without one they can't open the app, and are told why.
- They are asked when they open the app, not on every click. After at most an hour the app session ends, and the next opening asks again.
- For SSH and databases they are asked in the browser, before the code for `dnb connect` appears.
- AI agents and emergency accounts have no passkey and aren't asked.
- You can switch it on yourself. Once the app is live, only a security admin switches it off.

## Say who still needs your apps

From time to time your security team starts an [access review](administrator.md#access-reviews). You get an email, or find it under **Access reviews**: a list of the people who can open your apps, with the day they last did.

- **Still needed** confirms the access. **Remove** ends it now.
- Not sure? Look at when they last used it, and ask them. Removed by mistake? Click **Give back** while the review is open. After that, or if a security admin removed it, ask a security admin.
- Answer before the date shown. Access that nobody confirms is usually removed.
