# Single sign-on

Let people sign in with the provider your organization already uses, create and disable accounts automatically, and turn passwords off.

You need the *security admin* or *super admin* role in DNB and administrator access to your identity provider.

**Contents:** [Connect the provider](#1-connect-the-provider) · [Link your own account](#2-link-your-own-administrator-account) · [Accounts by email address](#3-let-people-sign-in-with-just-their-email) · [Automatic accounts](#4-create-and-disable-accounts-automatically-scim) · [Passwords off](#5-turn-passwords-off) · [Problems](#problems)

## 1. Connect the provider

**Identity providers → Add identity provider.** Create your groups in DNB first (**Groups**), so that you can map them.

### OpenID Connect: Okta, Entra ID, Google and most others

1. Choose your provider and enter its **issuer URL**, then click **Validate**. Examples:

   | Provider | Issuer URL |
   |---|---|
   | Okta | `https://your-company.okta.com` |
   | Microsoft Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` |
   | Google Workspace | `https://accounts.google.com` |
   | Keycloak | `https://keycloak.example.com/realms/<realm>` |

2. At the provider, create a *web application* and enter the **Redirect URI** that DNB shows, exactly as shown.
3. Copy the **client ID** and **client secret** into DNB. The secret is stored encrypted and never shown again.

### SAML 2.0: ADFS, Ping, OneLogin and others

1. Choose SAML and paste the provider's **metadata**, or its sign-in URL and certificate.
2. At the provider, enter the **ACS URL** and **SP entity ID** that DNB shows. Assertions must be signed.
3. Send the attributes `email`, `displayName` and `groups`.

### Both

4. **Claim mappings** say which field holds the email, name, groups and sign-in method. The defaults suit most providers. The sign-in method (`amr`) tells DNB whether someone used a second factor.
5. **Group mappings** connect the provider's groups to yours. Memberships are updated at every sign-in.
6. **Test login** opens the provider. Nobody is signed in; DNB shows what it received. Check the email, the groups and the sign-in strength.
7. **Enable.** This is only possible after a successful test.

New people get an account the first time they sign in, with no special rights.

## 2. Link your own administrator account

Administrator accounts are never linked to a provider automatically, because a mistake there could hand over your organization. Every administrator does this once:

1. Sign in as before, with your second factor.
2. **Open portal → Security → Single sign-on → Link to …**
3. Sign in at the provider with **the same email address** as your DNB account.

## 3. Let people sign in with just their email

If one installation serves one organization, this already works. With several, DNB must know which organization an address belongs to:

1. **Settings → Email domains → Add domain**.
2. Create the DNS TXT record that DNB shows.
3. Click **Verify**.

Without this, people use a link such as `https://access.example.com/login?org=acme`.

## 4. Create and disable accounts automatically (SCIM)

With SCIM the provider creates accounts, keeps groups up to date and, most importantly, disables people who leave. They are signed out everywhere at once.

1. **Identity providers → Automatic provisioning → New SCIM token.** Bind it to the provider you connected.
2. Copy the base URL and the token into the provider:
   - *Okta:* Provisioning → API integration
   - *Entra ID:* Provisioning → Admin credentials

SCIM never creates or changes administrators.

## 5. Turn passwords off

**Settings → Sign-in → Allow password sign-in**: switch it off. DNB allows this only when a provider is enabled and at least one super admin is linked to it.

Do these first:
- [ ] Every administrator linked their account (step 2)
- [ ] Two [emergency accounts](../operations.md#break-glass-access) are sealed. They work without the provider

While passwords are off, you can't disable the last provider a super admin uses.

## Problems

| What you see | What to do |
|---|---|
| The provider says `redirect_uri mismatch` | Copy the redirect URI from DNB again, including the path |
| "The `email` claim is missing" | Add the `email` scope or attribute at the provider, or map another claim that holds the address |
| Groups are missing | Many providers need a "groups claim" setting on the app. DNB asks for the `groups` scope only if the provider offers it. To always ask for it, change the order of the scopes on the provider's page: edited scopes are sent as they are |
| "Your identity provider did not confirm your email address" | The provider doesn't mark the address as verified. The person can link their account under **Security**, as in step 2 |
| "Administrator accounts are not linked to single sign-on automatically" | Step 2 |
| "Your organization's identity provider is not responding" | It is down or unreachable from DNB. If it lasts, use an [emergency account](../operations.md#break-glass-access) |
| Anything else | The provider's page shows the **last test result**. Failed sign-ins are in the **Audit log** (action `auth.login`) with the reason |

How sign-in is protected in detail: [Architecture](../architecture.md#sign-in).
