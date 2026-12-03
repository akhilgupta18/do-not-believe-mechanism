# Onboarding guide

This is the guide for the first administrator. The console has the same checklist at **Admin → Onboarding**. Progress is measured from real platform state: a step turns green when the thing it describes actually exists or works, not when you click a button.

| # | Step | Done when… | Where |
|---|---|---|---|
| 1 | Create organization | An organization profile exists | Onboarding → Organization |
| 2 | Configure identity provider | An OIDC IdP has passed a test login and is enabled | Identity providers → Add |
| 3 | Invite users | More than one user exists | Users → Invite |
| 4 | Deploy first connector | At least one connector is **healthy** | Connectors → Deploy connector |
| 5 | Register a private application | An app is **published** | Applications → Add application |
| 6 | Create an access policy | An active allow policy exists | Policies → New policy |
| 7 | Test access as a user | An access was allowed, or a simulation was run | Portal, or Policies → Simulate |
| 8 | Review audit logs | An admin opened the audit log | Audit log |

Also worth doing early: **Settings → Email** (invitations are then emailed) and **Alerts by email** or **Alerts in Slack and Teams**, so administrators hear about emergency access, locked accounts, offline connectors, failed backups and policy requests ([details](operations.md#email-and-alerts)).

Steps 2 and 3 can be skipped. You can keep using local accounts while you evaluate.

## 1. Organization
Enter the organization name and primary email domain. The domain helps you recognise who belongs to your organization when inviting users.

## 2. Identity provider (wizard)
1. **Choose provider:** Okta, Microsoft Entra ID, Google Workspace, generic OIDC, or **SAML 2.0** (ADFS, Ping, OneLogin, or Okta/Entra SAML apps). For SAML, paste the IdP metadata (or the SSO URL and signing certificate), then copy the ACS URL and SP entity ID shown into your IdP. The rest of the steps (mappings, test login, enable) are the same.
2. **Issuer URL**, then **Validate**. The platform fetches `/.well-known/openid-configuration` and shows the endpoints it found. Only public `https://` URLs are accepted.
3. **Client ID / secret.** Register the **Redirect URI** shown by the wizard in your IdP exactly as displayed, e.g. `https://access.example.com/api/auth/oidc/callback`. The secret is encrypted and never displayed again.
4. **Claim mappings:** `email`, `name`, `groups`, and `amr` (used to recognise MFA and phishing-resistant sign-ins).
5. **Group mappings:** map IdP group values to platform groups. Memberships are synced at every sign-in.
6. **Test login:** opens your IdP in a new window. No session is created; the result (claims received, groups mapped, auth strength) is shown on the provider page.
7. **Enable.** This is only possible after a successful test.

**Automatic provisioning (optional):** on the Identity providers page, create a SCIM token and paste the base URL and token into your IdP. Okta: Provisioning → API integration. Entra ID: Provisioning → Admin credentials. New hires, leavers and group changes then sync automatically, and deactivation signs people out everywhere immediately.

Troubleshooting:
- `redirect_uri mismatch` → copy the redirect URI from the wizard exactly, including the path.
- "The `email` claim is missing" → add the `email` scope, or map another claim such as `preferred_username`.
- Groups missing → many IdPs need a "groups claim" setting on the app registration. The `groups` scope is requested only if your IdP advertises it; to always send it, change the order of the scopes on the provider page (edited scopes are sent as they are).

## 3. Users
**Invite** emails a one-time link (valid 7 days) if a mail server is set up (Settings → Email); otherwise it shows the link, and you send it over a trusted channel. Put users into **groups** that match teams; policies are written against groups. Roles are least privilege by default: everyone is a `user`. Grant `app_owner`, `auditor` or `security_admin` only where needed.

## 4. Connector
Create a **connector group** for each network location, click **Deploy connector**, and copy the Docker, Kubernetes or Helm command. The page waits live for the connector to check in.
- Stuck on "waiting" → the host needs outbound HTTPS to the control plane; the token expires after 1 hour (generate a new one).

## 5. Application (8-step wizard)
1. Choose the type.
2. Enter the internal address. This is the hostname and port as seen **from the connector**.
3. Assign an owner.
4. Choose the sensitivity. This sets mandatory guardrails; for example, critical requires a security key and a managed healthy device.
5. Choose the connector group.
6. Choose who should have access (creates a policy from a template).
7. **Test connectivity:** the connector performs a TCP check against the internal address. It works right after saving the app (the connector refreshes its app list on demand).
8. Review and publish.

## 6. Policy
Start from a template, or type a sentence such as *"Allow Engineering to access GitLab from managed healthy devices with MFA"*. Use **Simulate** to check a real user, and **Preview impact** to see who gains or loses access. If you're unsure, save it in **monitor mode** first.

## 7. Test as a user
Open the **portal** (or sign in as a demo user). Allowed apps open through the broker. Blocked apps explain why in plain language and say what to do.

## 8. Audit
Every sign-in, decision and admin change is recorded with actor, target, source IP, device, request ID, the decision explanation and risk context. Use **Verify integrity** to check the tamper-evident hash chain.

## For end users
- **My device:** register your device once. If a check fails (e.g. disk encryption), the page explains how to fix it; then click **Re-check posture**.
- **Passkeys:** on **Security**, add a passkey (fingerprint, face or device PIN). After that you can choose "Sign in with a passkey" with no password needed, and apps that require the strongest sign-in will open.
- **Access denied?** The message says exactly why ("This app requires MFA", "Your device is not registered", …) and what to do next.
