# User guide

How to open your company's apps with DNB. No technical knowledge needed.

Your IT department gives you an address, such as `https://access.example.com`. In this guide, that is **the portal**. Save it as a bookmark.

## Sign in for the first time

**If your company uses its own sign-in page** (Microsoft, Google, Okta and so on): open the portal, click **Continue with …** and sign in as you always do.

**If you received an invitation link:**
1. Open the link. It works for 7 days.
2. Choose a password with at least 12 characters.
3. You see the **Security** page. Click **Set up authenticator app**, scan the code with an app such as Google Authenticator, Microsoft Authenticator or 1Password, and type the 6 digits it shows.

Do step 3 right away. After 30 minutes you need a new link from IT for it.

**Tip:** on **Security**, also add a **passkey**. Then you sign in with your fingerprint, face or PIN, without a password or code.

## Register your computer

Some apps open only from a registered computer. The portal tells you if you need this.

1. IT usually installs a small program called *device agent* for you. It checks whether your computer is encrypted, protected and up to date. It doesn't read your files and changes nothing.
2. In the portal, **on that computer**, open **My device** and click **Get enrollment command**.
3. Copy the command into a terminal and run it within 10 minutes. If you don't know how, ask IT.
4. A link opens in your browser, or is shown. Open it on the same computer.

**My device** then shows the state of your computer. If it says **Blocked**, the page tells you what is missing. After a new registration this is often *"not managed"*: IT has to confirm your computer first.

## Open an app

**My apps** shows what you may use.

![My apps](../images/portal.png)

| It says | It means |
|---|---|
| **Available** | Click it |
| **Action required** | You have to do something first. The tile says what |
| **Unavailable** | The app can't be reached at the moment. It isn't your fault |

## When you are refused

The message says why, and what you can do.

![Refused, with reasons and how to fix them](../images/access-denied.png)

| It says | Do this |
|---|---|
| This app requires multi-factor authentication | Sign out and in again, this time with the code or a passkey |
| This app requires a phishing-resistant sign-in | Sign in with a passkey. Add one under **Security** if you don't have one |
| Your device is not registered | [Register your computer](#register-your-computer) |
| Disk encryption is off | Windows: turn on BitLocker. Mac: turn on FileVault. On a company computer, ask IT |
| Your device is not managed | Ask IT to confirm your computer |
| Outside the allowed time | Try again during the allowed hours |
| You are not a member of a group that has access | Ask the person responsible for the app, or IT |
| Too many requests | Wait a minute |

You fixed something on your computer? It is checked again every 5 minutes.

If it still doesn't work, contact IT and give them the **Reference** from the bottom of the message. They can look up exactly what happened.

## Use SSH, databases and similar

These apps need the program `dnb` on your computer. IT can give it to you.

1. Click the app in the portal and copy the command it shows. It works for 5 minutes:

   ```bash
   dnb connect bastion --code dnbc_… --local-port 2222 --url https://access.example.com
   ```

2. Run it and leave the window open.
3. Connect your usual program to `127.0.0.1` and that port, for example `ssh -p 2222 you@127.0.0.1`.

The connection closes when your access ends or you press Ctrl-C.

## Let an AI agent work for you

If your company offers AI agents:

1. Open **AI agents** and choose the agent, the apps, what it may do, and for how long.
2. Give the agent the id that is shown.

It can never do more than you can yourself. You can stop it there at any time.

## Frequent questions

**I have a new phone, or lost the old one.** Ask IT to reset your authenticator app. They send you a link to set it up again.

**"Enter your organization."** Use the short name from the link IT sent you, such as `acme`.

**How long do I stay signed in?** Up to 12 hours, or until you haven't used it for an hour, unless your company changed that.

**Does DNB see what I do in an app?** It records which app you opened, when, from where, and whether you were allowed to. Your traffic passes through your company's own DNB server.

**I see a session I don't recognise.** Under **Recent sessions** on **My apps** you can end it. Tell IT straight away.
