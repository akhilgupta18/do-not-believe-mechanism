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

1. IT usually installs a small program called *device agent* for you. It checks whether your computer is encrypted, protected and up to date. It doesn't send your files or what is in them, and it changes no settings; it only adds this computer's certificate to your browsers. If your organization looks for known harmful files, it compares the checksums of files in folders such as Downloads with a list, on your computer.
2. In the portal, **on that computer**, open **My device** and run the command it shows in a terminal. It needs administrator rights: on a company computer, IT does this step with you.
3. The command prints a link. Open it in your browser: the portal shows a code. Type it into the waiting command within 10 minutes. Only that command can use the code; never type a code into one you didn't just start.
4. Another link opens in your browser, or is shown. Open it on the same computer.

You use a second browser on this computer? Run `dnb-agent claim` for another link, and open it there.

Phones and tablets can't be registered: they open only apps that need no registered computer.

You can register up to 10 computers. **My device** then shows the state of this one. If it says **Blocked**, the page tells you what is missing. After a new registration this is often *"not managed"*: IT has to confirm your computer first.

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
| This app requires a phishing-resistant sign-in | Sign in with a passkey. Add one under **Security** if you don't have one. For that you need to be signed in with an authenticator code; if you have no authenticator app yet, ask IT for a setup link |
| Your device is not registered | [Register your computer](#register-your-computer) |
| Disk encryption is off | Windows: turn on BitLocker. Mac: turn on FileVault. On a company computer, ask IT |
| Your device is not managed | Ask IT to confirm your computer |
| Outside the allowed time | Try again during the allowed hours |
| You are not a member of a group that has access | [Ask for the app](#ask-for-an-app-for-a-while), or ask the person responsible for it, or IT |
| Too many requests | Wait a minute |

You fixed something on your computer? It is checked again every 5 minutes.

If it still doesn't work, contact IT and give them the **Reference** from the bottom of the message. They can look up exactly what happened.

## Ask for an app for a while

Some apps let you ask for access for a few hours or days, for example during an incident.

![Asking for an app, with a reason and a time](../images/request-access.png)

1. Turn on **Show apps I can't access** and click the app.
2. Say why you need it, such as *Incident #123: checking the production logs*, and for how long. Tick **Read-only is enough** if it is.
3. The app's owner or a security administrator decides. If email is set up, you get one either way.

Once approved, the app opens as usual, and its tile shows until when. Your computer and sign-in must still meet the app's requirements. Access ends by itself at that time, and open sessions end with it. Done early? **My access requests** → **End now**. A request still waiting can be withdrawn there too.

## Use SSH, databases and similar

These apps need the program `dnb` on your computer. IT can give it to you.

1. Click the app in the portal. It shows the command to run:

   ```bash
   dnb connect bastion --local-port 2222 --url https://access.example.com
   ```

2. `dnb` prints a link. Open it in the browser where you are signed in to the portal, and confirm that you just ran `dnb connect` yourself. If someone sent you such a link, cancel.
3. The portal shows a code, such as `K7QMD-2XWFA`. Type it into `dnb` within 5 minutes and leave the window open. The code works only in that `dnb`: someone who sees it can't use it. Never type a code into a `dnb` you didn't just start yourself.
4. Connect your usual program to `127.0.0.1` and that port, for example `ssh -p 2222 you@127.0.0.1`.

The connection closes after an hour at the latest, also in the middle of work (your company may have set another time), or when you press Ctrl-C. Run `dnb connect` again to go on. For long jobs on a server, use `tmux` or `screen` there.

Use `dnb connect` on your own computer only: anyone else signed in to the same computer could connect to that local port while it runs.

## Let an AI agent work for you

If your company offers AI agents (you need to be signed in with a second factor):

1. Open **AI agents** and choose the agent, the apps, what it may do, and for how long.
2. Give the agent the id that is shown.

It can never do more than you can yourself. You can stop it there at any time.

## Frequent questions

**I have a new phone, or lost the old one (or my security key).** When you sign in, click **Lost your authenticator app?** after your password. We email a code to your work address; if you are still signed in on another device, confirm there too. Then set up your new phone. If you lost a passkey and signed in with only your password, use **Security → Lost your passkey or authenticator app?**. You can also ask IT; they will check it's really you first. Administrators (including app owners and auditors) always go through IT. After any reset, apps marked high or critical stay closed for a while (24 hours by default), in case it wasn't you who asked.

**"Did you ask for this?" in my portal.** Someone wants to reset your sign-in: the help desk, or someone recovering it with your password. Click **Yes, it's me** only if you asked. If you didn't, click **No, it wasn't me** and change your password: IT is alerted.

**Change my password.** **Security → Password**. You need the current one (and, if you have an authenticator app or passkey, a sign-in with it in the last 30 minutes). You are signed out everywhere else. Forgot it? Ask your help desk for a reset link.

**My laptop was lost or stolen.** Under **My device**, click **Lost or stolen** next to it (sign in with your authenticator app or passkey first, if you have one). It can't be used any more, and you are signed out everywhere else. Tell IT too.

**"Enter your organization."** Use the short name from the link IT sent you, such as `acme`.

**How long do I stay signed in?** Up to 12 hours, or until you haven't used the portal or an app for an hour (an open page alone doesn't count), unless your company changed that.

**Does DNB see what I do in an app?** It records which app you opened, when, from where, and whether you were allowed to. Your traffic passes through your company's own DNB server.

**I see a session I don't recognise.** Under **Recent sessions** on **My apps** you can end it. Tell IT straight away.
