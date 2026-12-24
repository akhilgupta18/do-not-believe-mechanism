# Single sign-on

Let people sign in with the provider your organization already uses, create and disable accounts automatically, and turn passwords off.

You need the *super admin* role in DNB (a security admin can maintain a provider, but not add one, choose whom it is trusted for, or turn passwords off) and administrator access to your identity provider.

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

2. At the provider, create a *web application* and enter the **Redirect URI** that DNB shows, exactly as shown. It ends in your organization's ID and a short code for this issuer (`…/api/auth/oidc/callback/<organization id>/<code>`), so the answer of another provider can't pass for this one's. If you change the issuer URL later, register the new address.
   For Google, set the consent screen's user type to *Internal*, so only accounts of your Google Workspace can sign in (see **Who may sign up** below).
3. Copy the **client ID** and **client secret** into DNB. The secret is stored encrypted and never shown again.

<details>
<summary><b>At your provider, step by step:</b> Okta, Microsoft Entra ID, Google Workspace, Keycloak</summary>

Menu names change from time to time; these are the usual ones.

**Okta**
1. Admin Console → **Applications → Create App Integration** → *OIDC - OpenID Connect* → *Web Application*.
2. **Sign-in redirect URIs:** the Redirect URI DNB shows. **Assignments:** the groups that may use DNB.
3. Copy the client ID and secret from the app's **General** tab.
4. Groups: on the **Sign On** tab, edit *OpenID Connect ID Token* and set a **Groups claim**: name `groups`, filter *Matches regex* `.*` (or only the groups DNB needs).

**Microsoft Entra ID**
1. Entra admin center → **App registrations → New registration**. *Supported account types:* this organizational directory only.
2. **Redirect URI:** platform *Web*, the Redirect URI DNB shows. The issuer URL uses the **Directory (tenant) ID** from the app's overview.
3. **Certificates & secrets → New client secret.** Copy its *value* (not its ID) into DNB, and note when it expires.
4. Groups: **Token configuration → Add groups claim** → *Groups assigned to the application* (not *Security groups*: for someone in more than 200 groups Entra then sends none at all, and they lose their groups in DNB), and assign the groups to the app under **Enterprise applications**. Entra sends group IDs, not names: map those IDs in DNB's group mappings. Then **Add optional claim → ID**: `email` and `amr`. Without `amr`, Entra doesn't tell DNB about the second factor: every sign-in counts as password only, and apps that need MFA stay closed. Entra doesn't say whether an address is confirmed, so DNB would refuse new people: in DNB, on the provider's page, **Edit → Trust this provider's email addresses** (only for your own organization's directory, where IT sets the addresses).

**Google Workspace**
1. Google Cloud console → **APIs & Services → OAuth consent screen**: user type *Internal*.
2. **Credentials → Create credentials → OAuth client ID** → *Web application*; **Authorized redirect URIs:** the Redirect URI DNB shows.
3. Google sends no groups: put people into DNB's groups by hand (**Groups**, a group, **Add members**). Rules can also name people directly.

**Keycloak** (also free and self-hosted, if you have no provider yet)
1. Your realm → **Clients → Create client** → *OpenID Connect*; turn **Client authentication** on.
2. **Valid redirect URIs:** the Redirect URI DNB shows. The secret is on the client's **Credentials** tab.
3. Groups: **Client scopes** → the client's *dedicated* scope → **Add mapper → By configuration → Group Membership**: name `groups`, token claim name `groups`, *Full group path* off.
4. Second factor: Keycloak doesn't report it by itself. **Authentication → browser**: in the settings of *Username Password Form* set **Authenticator Reference** to `pwd`, of *OTP Form* to `otp`, and give both an **Authenticator Reference Max Age** (such as `3600`). Then add the mapper **Authentication Method Reference (AMR)** to the same dedicated scope. Passkeys: `hwk` on *WebAuthn Authenticator*.

</details>

### SAML 2.0: ADFS, Ping, OneLogin and others

1. Choose SAML and paste the provider's **metadata**, or its sign-in URL and certificate.
2. At the provider, enter the **ACS URL** and **SP entity ID** that DNB shows. Assertions must be signed.
3. Send the attributes `email`, `displayName` and `groups`.

People start at DNB. The provider's own tile for DNB doesn't work (DNB accepts only answers to a sign-in that began with it): hide it, or make it a link to DNB's address.

### Both

4. **Claim mappings** say which field holds the email, name, groups and sign-in method. The defaults suit most providers. The sign-in method (`amr`) tells DNB whether someone used a second factor.

   > **Entra ID sends it only when asked:** add the optional claim `amr` (see above).
   >
   > **Google doesn't send it.** DNB then can't know about a second factor, and counts the sign-in as password only: apps that need MFA, and all high and critical apps, stay closed. Two ways to solve it:
   >
   > - **Google sends your people on to Okta or another provider?** Connect DNB to that provider directly. It reports the second factor of every sign-in.
   > - **Everyone must use a second factor to get into Google?** Then say so: open the provider in DNB, click **Edit** and tick **Everyone who signs in here has used a second factor** (super admins). First make sure it's true: require 2-Step Verification for everyone in the Google Admin console, or a second factor at the provider Google sends people to. DNB can't check it, and if it isn't true, a stolen password opens apps that need MFA.
   >
   > For Google, this counts only for accounts of your own Workspace: its domain must be listed under **Who may sign up** or be a [verified email domain](#3-let-people-sign-in-with-just-their-email). It opens apps, but administrators still need a passkey, or their DNB password and a code, for sensitive changes.
5. **Group mappings** connect the provider's groups to yours. Memberships are updated at every sign-in.
6. **Test login** opens the provider. Nobody is signed in; DNB shows what it received. Check the email, the groups and the sign-in strength.
7. **Enable.** This is only possible after a successful test.

New people get an account the first time they sign in, with no special rights.

**Who may sign up.** On the provider's page, **Who may sign up** lists the email domains that may get new accounts (super admins). Empty means: anyone your own provider signs in. Google, and Microsoft's shared sign-in addresses (`common`, `organizations`, `consumers`), sign in anyone with an account there, so for them an empty list means your [verified email domains](#3-let-people-sign-in-with-just-their-email), and without any no new accounts are created. For Google, the address must also belong to your Google Workspace (the `hd` claim), not just end in your domain. People who already have an account can always sign in. Better still for Google: make the app *Internal* in Google Cloud, so only your Workspace can use it.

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
4. **Keep the record.** DNB checks it every day. When it is gone you get an alert, and after a week the domain no longer counts as verified.

Without this, people use a link such as `https://access.example.com/login?org=acme`.

**Has someone taken over your provider?** Open it in DNB, switch it off, and tick **Also sign out everyone who uses it**. Without that tick, people who came in through it stay signed in for up to 12 hours.

## 4. Create and disable accounts automatically (SCIM)

With SCIM the provider creates accounts, keeps groups up to date and, most importantly, disables people who leave. They are signed out everywhere at once.

1. **Identity providers → Automatic provisioning → New SCIM token.** Bind it to the provider you connected.
2. Copy the base URL and the token into the provider:
   - *Okta:* Provisioning → API integration
   - *Entra ID:* Provisioning → Admin credentials

SCIM never creates or changes administrators, and never adds one to a group. It does take them out of a group that it once put them in. Also:
- **Let SCIM make its groups.** It can't manage one that you created in DNB: if the names clash, rename or delete yours first.
- **Someone you disabled in the console stays disabled**: SCIM re-enables only accounts that SCIM disabled.
- **The sign-in address follows `userName`.** `emails` is a contact address, which DNB doesn't keep.
- **Someone invited who hasn't accepted yet stays invited** when SCIM marks them active; their invitation keeps working.
- **A group that a deny policy names can't be deleted**, through SCIM or the console: the deny would silently stop blocking anyone. Change the policy first.
- **Unknown attribute paths are refused** (`400 invalidPath`) instead of being ignored, so a lost deactivation shows up at the provider. Standard attributes DNB doesn't keep (title, phone numbers, the enterprise extension) are accepted and ignored.

### Replacing the provider, and people who leave

- **Replacing a provider:** after you delete the old one, people sign in through the new one and are linked again by their confirmed email (never administrators automatically). To redo one person's link by hand: **Users → person → Sign-in source → Remove link**.
- **Email changes** at the provider reach DNB at the next sign-in, when the provider confirms the new address and nobody else has it. The audit log shows `user.email_changed`.
- **Deleting a person** keeps them out: their next single sign-on is refused until you invite them again or SCIM provisions them again.

## 5. Turn passwords off

**Settings → Sign-in → Allow password sign-in**: switch it off, then **Review & save** at the top of the page and **Apply**. DNB allows this only when a provider is enabled and at least one super admin is linked to it.

Do these first:
- [ ] Every administrator linked their account (step 2)
- [ ] Two [emergency accounts](../outage.md#break-glass-access) are sealed. They work without the provider

While passwords are off, you can't disable the last provider a super admin uses, and a passkey alone no longer signs anyone in: it only confirms someone who came through the provider.

## Problems

| What you see | What to do |
|---|---|
| The provider says `redirect_uri mismatch` | Copy the redirect URI from DNB again, including the path |
| "The `email` claim is missing" | Add the `email` scope or attribute at the provider, or map another claim that holds the address |
| Groups are missing | Many providers need a "groups claim" setting on the app. DNB asks for the `groups` scope only if the provider offers it. To always ask for it, change the order of the scopes on the provider's page: edited scopes are sent as they are |
| "Your identity provider did not confirm your email address" | The provider doesn't mark the address as verified. If only your IT sets the addresses there (Entra ID), turn on **Trust this provider's email addresses** on its page. Or the person links their account under **Security**, as in step 2 |
| "Administrator accounts are not linked to single sign-on automatically" | Step 2 |
| "Accounts for your email domain can't be created through this sign-in" | The person's domain is not in **Who may sign up** (step 1). Add it, or invite them |
| "Your organization's identity provider is not responding" | It is down or unreachable from DNB. If it lasts, use an [emergency account](../outage.md#break-glass-access) |
| "Your account was removed by an administrator" | They were deleted in DNB. Invite them again, or let SCIM provision them again |
| The test login succeeds, but people can't sign in | The test result says whether the provider confirmed the email address (`email_verified`). Without it, new people get no account and existing ones aren't linked by email |
| Claim names such as `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | Allowed (up to 200 characters). Claim names with dots are looked up whole first |
| Anything else | The provider's page shows the **last test result**. Failed sign-ins are in the **Audit log** (action `auth.login`) with the reason |

How sign-in is protected in detail: [Architecture](../architecture.md#sign-in).
