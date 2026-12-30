# Devices

Make sure people open important apps only from computers that are in order.

**Contents:** [Get the programs](#1-get-the-programs) · [Install the agent](#2-install-the-agent) · [Decide what you require](#3-decide-what-you-require) · [Mark company computers](#4-mark-company-computers-as-managed) · [Device management and EDR](#5-connect-device-management-and-endpoint-protection) · [Certificates](#6-bind-browsers-to-devices-optional) · [Security chip](#keep-the-device-key-in-the-security-chip) · [Lost devices](#lost-or-stolen-devices)

You need the device agent when you have apps of **medium** sensitivity or higher, or policies that mention devices. A pilot with low-sensitivity apps works without it.

There is no agent for **phones and tablets**: they open only low-sensitivity apps ([guests](administrator.md#guests), who can only look, also medium ones). The minimum versions for iOS and Android in Settings count only for devices your device management reports.

## 1. Get the programs

Each [release](https://github.com/akhilgupta18/do-not-believe-mechanism/releases) has the two programs for people's computers, ready to run:

| Program | Who needs it | Files |
|---|---|---|
| `dnb-agent` | Every computer that should be registered | `dnb-agent-linux-x64`, `-linux-arm64`, `-macos-arm64`, `-windows-x64.exe` |
| `dnb` | People who use SSH, databases or other non-web apps | `dnb-linux-x64`, `-linux-arm64`, `-macos-arm64`, `-windows-x64.exe` |
| Service files | Computers with the agent | `dnb-agent.service` (Linux), `com.donotbelieve.agent.plist` (macOS), `install-windows.ps1` |

Take the release of the version you run, and check the download against `SHA256SUMS` from the same page:

```bash
sha256sum --ignore-missing -c SHA256SUMS        # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
```

That only finds a broken download: the list comes from the same page as the files, so whoever could replace one could replace both. **Before you install a program on other people's computers, check who built it**, with the [GitHub CLI](https://cli.github.com) and the version you downloaded:

```bash
gh attestation verify dnb-agent-linux-x64 --repo akhilgupta18/do-not-believe-mechanism \
  --signer-workflow akhilgupta18/do-not-believe-mechanism/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0
```

It must end with *Verification succeeded*. Then the file was built by this repository's release workflow from exactly that version, and not changed since. This doesn't replace a signature that Windows and macOS know; see below.

They run on their own, without Node.js; they are about 150 MB each, because they contain it. They aren't signed with a
company certificate: Windows SmartScreen and macOS Gatekeeper may warn. Sign them with your own certificate, or
distribute them with your device management. On macOS, a downloaded copy may need `xattr -d com.apple.quarantine dnb-agent`.

**Another system or processor** (an Intel Mac, Windows on ARM)? Build them there, with [Node.js](https://nodejs.org) 26
or later and a copy of this repository of the version you run:

```bash
npm ci --ignore-scripts
node scripts/build-clients.mjs        # writes dist/clients/dnb-agent and dist/clients/dnb
```

## 2. Install the agent

The agent reads settings, and files only for the [deeper checks](#3-decide-what-you-require) you switch on. It changes nothing on a computer except adding the device certificate to the person's browsers, and making keys for it and for itself.

It needs full rights (root, or SYSTEM on Windows), as other programs that check computers do: ordinary programs can't see the firewall's rules or other people's files. On Linux the service file takes away most of the rest: the system is read-only for it, and it can't load drivers or reach the memory of root's programs. That makes a flaw in the agent harder to use, but it is no wall. On Windows and macOS it isn't limited further ([threat model](../threat-model.md#6-residual-risks-and-planned-work), R34). It does need to write in people's home folders, for their browsers. Homes outside `/home` need a line of their own: `sudo systemctl edit dnb-agent`, `[Service]`, `ReadWritePaths=/srv/home`.

| System | Install | Then |
|---|---|---|
| **Linux** | The commands below | Enroll (below), then `sudo systemctl enable --now dnb-agent` |
| **macOS** | The commands below | Enroll, then `sudo launchctl bootstrap system /Library/LaunchDaemons/com.donotbelieve.agent.plist` |
| **Windows** | Copy `dnb-agent-windows-x64.exe` to `C:\Program Files\DoNotBelieve\dnb-agent.exe` | Run `install-windows.ps1` as administrator (below). It enrolls and creates a scheduled task |

In the folder with the downloaded files (they get their final names and become executable):

```bash
# Linux
sudo install -m 0755 dnb-agent-linux-x64 /usr/local/bin/dnb-agent
sudo install -m 0644 dnb-agent.service /etc/systemd/system/dnb-agent.service

# macOS: only root may write to the program, because the service runs as root
sudo install -d -o root -g wheel /Library/PrivilegedHelperTools
sudo install -m 0755 -o root -g wheel dnb-agent-macos-arm64 /Library/PrivilegedHelperTools/dnb-agent
sudo install -m 0644 -o root -g wheel com.donotbelieve.agent.plist /Library/LaunchDaemons/com.donotbelieve.agent.plist
```

On macOS the service writes to `/var/log/dnb-agent.log`. At 5 MB it starts the file again and keeps one older copy, `dnb-agent.log.1`.

The program `dnb` is installed the same way: `sudo install -m 0755 dnb-linux-x64 /usr/local/bin/dnb`. On Windows, rename it to `dnb.exe` and put it into a folder of the PATH. It needs no service and no administrator rights to run.

**Enroll.** On that computer, run the command shown under **My device** in the portal:

```bash
sudo /usr/local/bin/dnb-agent enroll --url https://access.example.com                         # Linux
sudo /Library/PrivilegedHelperTools/dnb-agent enroll --url https://access.example.com         # macOS
```

The full path matters: `sudo` doesn't look in these folders by itself (macOS, Red Hat). This guide writes `dnb-agent` for short from here on.

On Windows, the script does the same (Windows doesn't run downloaded scripts by default, hence the option):

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -AgentPath "C:\Program Files\DoNotBelieve\dnb-agent.exe" -Url https://access.example.com
```

The script takes whoever is signed in at the computer as the person who uses it. For someone else, add `-Person <their Windows account>`.

If you sign the program with your own certificate, add `-Publisher "<name in the certificate>"` (or its thumbprint). The script then refuses a program that isn't signed, was changed afterwards, or was signed by somebody else, before it starts it.

It prints a link. The person opens it, signed in to the portal, and types the code the portal shows (`Q4MZD-7KXWA`, once, within 10 minutes) into the waiting agent. The code works only for that agent, which holds a secret of its own: someone who sees the code can't enroll their computer with it. Never type a code into an agent you didn't just start yourself.

For scripts, in two steps: `dnb-agent enroll --url … --begin` (Windows: `-Begin`) prints the link and exits; then `dnb-agent enroll --url … --code <code>` (Windows: `-Code <code>`) enrolls.

**Linux:** the agent enrolls only if the service starts this very program and nothing else, with everything that was added to the unit (`systemctl edit`) taken into account, and if only root may change those files. Other options or settings are fine; an `ExecStartPre=` or a second `ExecStart=` is not. After a change, run `sudo systemctl daemon-reload` first.

Once enrolled, the agent prints or opens a second link. Opening it **in the browser on the same computer** connects that browser to the device. If it was missed, `dnb-agent claim` (with `sudo` on Linux and macOS, in an administrator's PowerShell on Windows) creates a new one. Do the same for a second browser on that computer: each one is linked by itself, and the others stay linked.

**The program's folder:** the service runs with full rights, so only administrators may be able to change the program and the folders it lies in. The agent checks that and doesn't enroll otherwise; the folders above are right. It also checks at every start, and writes an error to its log if somebody opened them since.

**Many computers:** deliver the program and the service with your device management, and let each person run the enrollment command once.

**People without administrator rights** can't run it: it needs `sudo`, or an administrator's PowerShell. Then you do it together, in two steps. You, or your device management, run `dnb-agent enroll --url … --begin` on the computer and give the link to the person. They open it in their portal and read the code to you, and you run `dnb-agent enroll --url … --code <code> --person <their account>` within 10 minutes (on Windows: `-Person`). Without `--person`, the certificate for browsers goes to whoever ran `sudo`. The second link has to be opened in the person's own browser.

**Check it** (with `sudo` on Linux and macOS, in an administrator's PowerShell on Windows): `dnb-agent facts` shows what the computer would report, and why. `dnb-agent status` shows whether it is enrolled.

### Update, enroll again, remove

**Update:** replace the program with the new one, then restart the service. The computer stays enrolled.

**Enroll again** (its certificate was revoked, or it was removed from DNB): the agent stops by itself then. Run the `enroll` command above again and start the service: it doesn't start on its own. It is then a new device in DNB: an administrator marks it as managed again, or it stays blocked while you require managed computers.

| System | Restart or start the service |
|---|---|
| **Linux** | `sudo systemctl restart dnb-agent` |
| **macOS** | `sudo launchctl kickstart -k system/com.donotbelieve.agent` |
| **Windows** (as administrator) | `Stop-ScheduledTask -TaskName DoNotBelieveAgent` before you replace the program (Windows doesn't let a running one be replaced), then `Start-ScheduledTask -TaskName DoNotBelieveAgent`. To *enroll again*, run `install-windows.ps1` instead: it does both |

**Remove:** first take the certificate out of the browsers, then stop the service and delete the files. After that, remove the device under **My device** in the portal (or an administrator does, under **Devices**).

| System | Commands |
|---|---|
| **Linux** | `sudo dnb-agent browser-cert --off`, `sudo systemctl disable --now dnb-agent`, `sudo rm -r /etc/systemd/system/dnb-agent.service /usr/local/bin/dnb-agent /var/lib/dnb-agent` |
| **macOS** | `sudo dnb-agent browser-cert --off`, `sudo launchctl bootout system/com.donotbelieve.agent`, `sudo rm -r /Library/LaunchDaemons/com.donotbelieve.agent.plist /Library/PrivilegedHelperTools/dnb-agent "/Library/Application Support/dnb-agent"` |
| **Windows** (as administrator, while the person is signed in) | `dnb-agent browser-cert --off`, `Stop-ScheduledTask -TaskName DoNotBelieveAgent`, `Unregister-ScheduledTask -TaskName DoNotBelieveAgent`, then delete `C:\Program Files\DoNotBelieve` and `C:\ProgramData\DoNotBelieve\agent`. The computer's own key stays in Windows' store; once the device is removed in DNB, it is of no use to anybody |

## 3. Decide what you require

**Settings → Device posture.** Changes count after **Review & save** at the top of the page, then **Apply**.

| Check | At the start | If it fails |
|---|---|---|
| Managed by your IT | required | blocked |
| Disk encryption (BitLocker, FileVault, LUKS) | required | blocked |
| Endpoint protection running | required | blocked |
| Firewall | not required | warning |
| Minimum version | macOS 26.0, Windows 10.0.19045, iOS 17, Android 13 | blocked |
| Last report | within 24 hours | blocked |
| Device certificate | not required | blocked |

The agent needs macOS 26 or later. Some older Macs can't get it; they are blocked. A minimum version that you set yourself stays as it is: if it is lower, raise it.

Changes apply at once to everyone. **During a pilot, switch off what you can't meet yet**, above all *managed*. Otherwise every newly registered computer is blocked until you mark it.

**Disk encryption** is about the disk that the system runs from: on Linux the one that holds `/`, with everything below it (all of them must be encrypted), on Windows the system drive, on macOS FileVault. Other disks aren't looked at. If data may be on them, encrypt them through your device management.

**Firewall on Linux:** the agent follows the rules in the kernel, whoever wrote them (ufw, firewalld, nftables, iptables). The firewall counts as on when a new connection from outside is refused on every network card, over IPv4 **and** IPv6, unless a rule allows that port or address. Often forgotten: rules made with `iptables` are for IPv4 only, so IPv6 needs the same with `ip6tables`, or has to be switched off. Rules the agent doesn't understand don't count. `sudo dnb-agent facts` says why.

The agent recognises endpoint protection by the names of running programs, counting only programs that run as root (on Windows, as SYSTEM): anyone can start a program with an EDR's name, but not as root. For a product it doesn't know, set `DNB_AGENT_EDR_PROCESSES=name1,name2` for the service:

- Linux: `sudo systemctl edit dnb-agent`, add `[Service]` and `Environment=DNB_AGENT_EDR_PROCESSES=name1,name2`, then `sudo systemctl restart dnb-agent`.
- macOS: the service's plist file has the key `EnvironmentVariables` already. Add `<key>DNB_AGENT_EDR_PROCESSES</key><string>name1,name2</string>` inside its `<dict>` (not a second `EnvironmentVariables`), and load the file again.
- Windows: `[Environment]::SetEnvironmentVariable('DNB_AGENT_EDR_PROCESSES', 'name1,name2', 'Machine')`, then restart the computer.

### Deeper checks

Also under **Settings → Device posture**. All are off at first. For each one choose **Off**, **Warn** or **Block**:

| Check | What you set | Fails when |
|---|---|---|
| Security updates installed | Days they may wait (7) | Security fixes have been waiting longer |
| Restarted after updates | Days a restart may wait (7) | A restart has been needed for longer |
| Screen locks by itself | Minutes (15) | The lock is off or starts later |
| Only approved administrators | Account names | Another account has administrator rights: through sudo, or a group such as `sudo`, `wheel` or `docker` (anyone in `docker` can become root) |
| Application protection on | | Neither AppArmor nor SELinux is enforcing |
| Secure Boot on | | It is off, or the computer doesn't start in UEFI mode |
| Required software installed | Names | One of them isn't installed (or running as root) |
| No forbidden software | Names | One of them is installed, or just running |
| No known-bad files | A list of SHA-256 values | One of these files is on the computer |
| No new startup entries | (Warn only) | Something newly starts by itself, and nobody has approved it |

**What leaves the computer.** The agent collects only the checks you switch on, and sends only the answer: how many updates wait, not which. Names of administrator accounts are sent, because you have to judge them. Switching a check off deletes its answers; the check history keeps the results it already has. `dnb-agent facts` shows what a computer reports; `sudo dnb-agent facts --all` also tries the checks you haven't switched on, and sends nothing.

**Software names** are the names your package manager uses, such as `openvpn`. `*` stands for any characters: `teamviewer*`. Upper and lower case don't matter. DNB looks in packages (dpkg, rpm), snaps, Flatpak apps and running programs. The agent answers only for your names, and only with the name you wrote: you never see a list of someone's software. Somebody who renames a forbidden program can hide it, so this finds habits, not attackers.

**Known-bad files.** Fill the list under **Settings → Known-bad files**: up to 5,000 SHA-256 values, for example from a security bulletin. The output of `sha256sum` can be pasted as it is, at most 1,000 lines at a time. Super admins change the list. The agent compares on the computer itself, and reports only a file that is on your list, with its place (`~` stands for someone's own folder). With more than 200,000 files in the places it looks at, the answer is "not checked". On Linux it also checks the files of the programs that people have running, wherever they are. Of programs that root runs, it knows only the name they were started with.
- It looks where programs run from and where downloads land: running programs, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/opt`, `/tmp`, `/var/tmp`, `/dev/shm`, and in each home folder the top level, the download and desktop folders (also under their translated names), `bin`, `.local/bin` and `.config/autostart`. Home folders of people from a company directory are found below `/home`, or elsewhere once they run something. It doesn't search the whole disk, inside archives, or files over 512 MB.
- A find raises a **high** risk signal for the computer's owner and alerts administrators (category **Emergency access**). With **Block**, the computer also loses its healthy state.
- The search goes on in the background. With very many files, or after a restart, the result can take a while: until then the check only warns, for up to a day. The agent remembers checksums (not names) of unchanged files, so later searches are quick.
- Files and folders the agent isn't allowed to read, such as some AppImage programs, don't fail the check. Their number is shown with the result.
- One computer alerts once, however often the file comes and goes, until someone resolves its signal.
- DNB never deletes or stops anything. Clean the computer, then resolve the signal under **Risk signals**. Resolving it alone doesn't unblock the computer: the file has to be gone, or off the list. Taking a file off the list also resolves the signals that were only about it.
- One changed byte gives a file another SHA-256 value, so this finds files you already know, not new malware. It doesn't replace endpoint protection.

**New startup entries.** The first time it looks, the agent notes what starts by itself: systemd services and timers, cron jobs, sign-in programs, start scripts, udev rules. That record stays on the computer. Later it reports only what is new or changed since then, and only if it didn't come unchanged with an installed package (dpkg or rpm). You see the place, the kind and the program that is started, never its arguments, because they can hold passwords.
- Open the device's page and choose **Approve**, or ask the owner about it. An approval counts for every computer, for exactly this place and content (for a link in someone's home: where it leads, and what is there if that is in the same home). If the entry changes later, it is reported again. The page shows up to 100 entries, and the next ones as you approve these. **Settings → Approved startup entries** takes an approval back.
- This check only warns and never blocks: most new entries are somebody's ordinary work.
- What was there before the first look counts as known. Switch the check on early, best on fresh computers. Changes to shell files such as `~/.bashrc` are not looked at.
- If the agent's record is deleted, it starts over, and the audit log says so. Enrolling a computer again also starts a new record.

**Start with Warn**, look at **Devices** for a week, then change to **Block**. After a change, computers have half an hour to answer before a missing answer blocks.

**"Could not be checked"** counts as failed, and the reason is shown on the device's page. The usual ones:
- The agent doesn't run as a system service, so it can't read the sudo rules, other people's folders or the startup entries.
- The package lists are more than 7 days old, or the list of security updates was signed more than 10 days ago (an update check that runs but brings nothing new): turn on your distribution's daily update check, and see what `apt update` or `dnf makecache` says.
- The desktop is neither GNOME nor KDE, or nobody has signed in to it yet.
- The computer runs macOS or Windows. The agent can't run these checks there yet, so **Applies to** is set to Linux only.

Supported so far: Debian, Ubuntu, Fedora and Red Hat-like systems for updates; GNOME and KDE for the screen lock. Install the `dnb-agent.service` that comes with the agent: without it Fedora and Red Hat can't list updates, and a network drive that is down can hold up more checks.

## 4. Mark company computers as managed

Nobody can claim this for their own computer. Either:
- open **Devices → device** and switch on **Managed by IT**; or
- let your device management report it, as follows.

**What else you can do on a device's page:**

| Button | What it does |
|---|---|
| **Re-check posture** | Judges the last report again, for example after you changed what you require. It doesn't ask the computer anything new: that comes with its next report, at most 5 minutes later |
| **Revoke certificate** | Ends the device's certificate and the agent's credential at once, and closes the apps opened from it. The person stays signed in elsewhere and enrolls the computer again. For a computer whose files may have been copied |
| **Revoke device** | Removes the device altogether. For a computer that is no longer used |
| **Report lost** | Everything of *Revoke certificate*, and it can never come back, its owner is signed out everywhere and the security team is alerted. For one that is [lost or stolen](#lost-or-stolen-devices) |

## 5. Connect device management and endpoint protection

### CrowdStrike Falcon and Microsoft Defender

A computer that was taken over can make its own agent say that all is well. Your endpoint protection sees more, so DNB asks it: for alerts every minute, for the state of each computer every ten.

1. Create a key that can only read:
   - **CrowdStrike:** *Support and resources → API clients and keys*, scopes **Alerts (Read)** and **Hosts (Read)**.
   - **Defender:** an app registration in Entra with the application permissions **Alert.Read.All** and **Machine.Read.All** of *WindowsDefenderATP*, your administrator's consent, and a client secret.
2. **Devices → MDM & EDR integrations → Connect a service.** The key is tried first and stored encrypted.
3. **Link computers:** say which computer is which device. DNB suggests those with the same serial number or name; you confirm. Until then nothing counts for a device, because a computer can claim any name.

| There | Here |
|---|---|
| A new alert (low to critical) | A risk signal for the device and its owner. Apps close to them if the risk is above what their rules and guardrails allow |
| The alert is closed | The signal ends. One that you resolved in DNB stays resolved unless the alert is opened again |
| CrowdStrike cut the computer off (network containment) | A critical signal until it is lifted |
| The sensor doesn't work, is gone, or has been silent for 48 hours while the computer is used | The check *endpoint protection* fails, whatever the agent says |
| The sensor works | Nothing by itself: the device agent has to say so, too |

If the service can't be reached, what it said last stays. DNB alerts the administrators after four failed attempts, in less than ten minutes. Alerts on computers you haven't linked are listed as risk signals without a person.

Built from the vendors' published API definitions and tested with stand-ins for both, **not yet with a real CrowdStrike or Defender account**. Look at the first alerts yourself: compare what the service shows with **Risk signals** in DNB.

### Intune and Jamf Pro

DNB asks your device management every ten minutes which computers are the company's, and whether they are in order.

1. Create a key that can only read computers:
   - **Intune:** an app registration in Entra with the application permission **DeviceManagementManagedDevices.Read.All** of *Microsoft Graph*, your administrator's consent, and a client secret.
   - **Jamf Pro:** under *Settings → API roles and clients*, a role with the privilege **Read Computers**, and a client with this role. The server must be reachable at a public https address.
2. **Devices → MDM & EDR integrations → Connect a service.** The key is tried first and stored encrypted.
3. **Link computers:** say which computer is which device. DNB suggests those with the same serial number or name; compare them with your list and confirm. Linking makes a device *managed*, so it needs a fresh sign-in.

| There | Here |
|---|---|
| The computer is managed | *Managed by your IT* is met. You can't change it by hand while it is linked |
| It is retired, wiped or no longer listed | Not managed any more: with this requirement on, its apps close |
| Intune says *not compliant* | The computer is blocked. During Intune's grace period it still counts as in order |
| The disk isn't encrypted | The check *disk encryption* fails, whatever the agent says |

Jamf has no verdict of its own about a computer, so DNB takes *managed* and FileVault from it. The system version always comes from the agent, because device management hears of an update later. If the service can't be reached, what it said last stays, and the administrators get an alert after four failed attempts. Unlinking a computer ends *managed* until somebody vouches for it again. Deleting the whole connection doesn't: its computers stay marked as managed, so look at them under **Devices**.

Built from Microsoft's and Jamf's published API pages and tested with stand-ins, **not yet with a real account**.

### Others, through a webhook

Other products can report through a signed webhook. You need a small script or automation that translates.

1. **Devices → MDM & EDR integrations → Add integration.** Choose the **Type**: *MDM* may send only `device.compliance`, *EDR* only `edr.status` and `edr.alert`, *Generic* all four events below. Copy the address and the secret, which is shown only once.
2. On each device's page, enter its **MDM serial** from your device management. DNB never trusts a serial number that a computer reports about itself.
3. Send events:

   ```bash
   BODY='{"events":[{"type":"device.compliance","device":{"serialNumber":"C02XK1ABJG5H"},"managed":true,"compliant":true}]}'
   TS=$(date +%s)
   SIG="v1=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$INTEGRATION_SECRET" -hex | sed 's/^.* //')"
   curl -X POST "https://access.example.com/hooks/v1/signals/$INTEGRATION_ID" \
     -H 'content-type: application/json' -H "X-DNB-Timestamp: $TS" -H "X-DNB-Signature: $SIG" -d "$BODY"
   ```

| Event | Fields | Effect |
|---|---|---|
| `device.compliance` | `device`, and any of `managed`, `compliant`, `diskEncrypted`, `osVersion` | `managed` replaces what was set before. `osVersion` counts until the agent sees another version than before (an update). `compliant: false` blocks the computer. For `diskEncrypted` both must say yes |
| `edr.status` | `device`, `edrRunning` | Endpoint protection is running or not. Ignored for a device that is linked to CrowdStrike or Defender: there only the service's own word counts. The same goes for `device.compliance` and Intune or Jamf |
| `edr.alert` | `device` or `user`, `severity`, `title`, `description` | Raises the person's risk |
| `user.risk` | `user`, `severity`, `title` | Raises the person's risk |

`device` is `{"serialNumber": "…"}` or `{"id": "dev_…"}`. The time may differ by up to 5 minutes, and each signature works once.

The answer says for each event what happened: `applied`, `unmatched` (no device with this number, or no such person: nothing was done), `ignored`, `not_allowed` or `invalid`. Unmatched and refused events are in the audit log, too.

## 6. Bind browsers to devices (optional)

Normally a browser proves which device it is on with a cookie. With certificates, a stolen cookie is worthless on another computer, for web apps and for `dnb connect`. This needs a proxy that asks for client certificates. The steps are for Kubernetes with [Envoy Gateway](../install-kubernetes.md#have-this-ready).

1. Export the certificate authority, with the [operator token](../multiple-organizations.md#turn-on-the-operator-api):

   ```bash
   curl -H "Authorization: Bearer $DNB_PLATFORM_TOKEN" https://access.example.com/platform/v1/device-cas.pem > ca.crt
   kubectl -n do-not-believe create secret generic dnb-device-cas --from-file=ca.crt
   ```

   It holds the authority of every organization. Repeat this after adding one.
2. `helm upgrade … --reuse-values --set deviceMtls.enabled=true` (without `--reuse-values`, Helm resets every value you don't name). The chart refuses this without its NetworkPolicy: any pod could then forge the certificate header.
3. Make sure each device's certificate is in its browsers. The agent does this by itself (see below). Check a few devices before the next step.
4. **Settings → Device posture → Require browsers to present the device certificate.**

With another proxy: let it ask for client certificates signed by this authority, pass the certificate on in a header it always overwrites, and set [`DNB_CLIENT_CERT_HEADER`](../configuration.md#traffic-and-proxies). Device agents prove their key with every call anyway; connectors have to present their certificate if you set [`DNB_CONNECTOR_CERT_REQUIRED`](../connector-model.md#credentials).

Certificates are valid for 30 days and renewed by the agent. After a renewal, browsers may use the previous one for 7 more days. A computer that was off when its certificate ended renews it by itself (up to 90 days later).

### How the agent puts the certificate into browsers

`dnb-agent enroll` puts a certificate into the browsers of the person who runs it, and the agent replaces it after every renewal. It has a key of its own: the key that the agent signs its calls with never leaves the agent, and neither certificate works in place of the other. If that isn't possible just then (nobody signed in, no browser yet), the service tries again every ten minutes. `--no-browser-cert` skips this. `dnb-agent browser-cert` does it again (for example after installing a new browser), and `dnb-agent browser-cert --off` takes the certificate out and stops doing it.

| System | Where | Notes |
|---|---|---|
| Windows | The person's own store (`Cert:\CurrentUser\My`). Windows makes the key there and gives it to nobody; it is never in a file | Edge and Chrome use it; Firefox does too, unless that was turned off. The service fills it while the person is signed in, also after every renewal; they need no administrator rights. It is for whoever was signed in at the computer during the installation. Someone else, or nobody then? As administrator: `dnb-agent browser-cert --person <their Windows account>` |
| macOS | The user's login keychain. The keychain makes the key there and gives it to nobody; it is never in a file. Other programs must ask the person before they use it, except scripts for macOS' own script language | macOS 26 or later. Safari, Chrome, Edge and Firefox use it. The browser asks once before it uses the key. |
| Linux | Chrome and Chromium (`~/.pki/nssdb` or, in newer versions, `~/.local/share/pki/nssdb`) and every Firefox profile | Needs `certutil`: package `libnss3-tools` (Debian, Ubuntu) or `nss-tools` (Fedora, RHEL). Firefox with a primary password is skipped. |

When the agent runs as root (`sudo dnb-agent enroll`, and the service), it acts as the user who ran sudo, or the one you name: `sudo dnb-agent browser-cert --person <account>`. The agent's own key is not affected; it is in the computer's security chip where there is one ([below](#keep-the-device-key-in-the-security-chip)).

**Linux:** the key is made inside each browser's own database, so every browser has a key and a certificate of its own. Nothing about it is ever in a file of the agent, and there is no password. But these databases aren't protected by a password either (browsers would ask for it at every start): programs of the same person can read the key there. Other people can't. With the key in the TPM chip, they can't either ([below](#keep-the-browsers-key-in-the-security-chip-too-windows-linux)).

**Which key is where.** A computer has two kinds of keys, and they are protected differently:

| | The agent's own key: signs every call to DNB, *is* the computer's identity | The browsers' key: shows that a browser runs on this computer |
|---|---|---|
| **Linux** | In the TPM chip if there is one and `tpm2-tools` is installed; otherwise a file that only root can read | In each browser's database; in the TPM chip only after `dnb-agent browser-cert --tpm` |
| **Windows** | In the TPM chip if there is one; otherwise with Windows, which gives it to nobody. Only SYSTEM and administrators can use it | In the person's key store, never given out; in the TPM chip only after `dnb-agent browser-cert --tpm` |
| **macOS** | In the Secure Enclave, the security chip of every Mac with macOS 26. Only root can use it | In the login keychain, never given out. Not in the Secure Enclave |

Where the chip refuses, the agent falls back to the next place in the table and says so. `dnb-agent status` shows where the key is. A key that is only *with Windows* is **not** protected by hardware: somebody with administrator rights and the right tools could still get it.

Tested on real machines: Linux (Chrome and Firefox databases), Windows (`Cert:\CurrentUser\My`, key not exportable) and macOS (login keychain, also filled by the root daemon through `sudo`), including renewal, opting out and in, and a lost device. Windows and macOS run on GitHub's computers, for pull requests that touch the agent and before every release ([`.github/workflows/agent-os.yml`](../../.github/workflows/agent-os.yml)). Not tested there: a browser actually presenting the certificate through ingress mutual TLS.

### Keep the device key in the security chip

The agent signs every call to DNB with the device's private key, so whoever only copies its credential can do nothing with it. With the key in a file, somebody who becomes root, or gets the disk unencrypted, could copy both and pretend to be this computer elsewhere. A security chip (TPM 2.0, or the Secure Enclave of a Mac) makes the key itself and never gives it out. The agent uses the chip by itself where there is one; on Linux it needs `tpm2-tools` for that. `--tpm` insists on it, `--no-tpm` prevents it:

```bash
sudo apt install tpm2-tools                                   # Linux only. Fedora, RHEL: dnf install tpm2-tools
sudo dnb-agent enroll --url https://access.example.com --tpm
```

In a script with `--begin` and `--code`, put `--tpm` or `--no-tpm` on the second command. A computer that is enrolled already keeps its key where it is until you enroll it again. The device's page shows where the key is, for example **Key: In the TPM chip, says its agent**: DNB believes the agent about that.

- Clearing the TPM in the firmware settings, or erasing the Mac, destroys the key: enroll again. The same goes for a restored backup of the agent's folder that is older than the last renewal.
- Checked with a software TPM and the real `tpm2` commands on Linux; in the Secure Enclave of a real Mac, and on Windows without a chip, by the tests on GitHub's computers. **Not tried yet:** the TPM of a real computer, and a Mac after a restart before anybody has signed in. Try it on one first.

### Keep the browsers' key in the security chip, too (Windows, Linux)

```bash
sudo dnb-agent browser-cert --tpm        # Windows: as administrator, while the person is signed in
```

Programs of the person can then still *use* the key while they run on this computer, but not *copy* it. If the chip can't make it, the agent says so and puts the key nowhere else; `--no-tpm` goes back.

- **Windows:** after running the installer again, choose `--tpm` again. The script reminds you.
- **Linux:** it needs two more packages, in version 1.9 or later: `sudo apt install libtpm2-pkcs11-1 libtpm2-pkcs11-tools` (Ubuntu 24.04, Debian 13), or `sudo dnf install tpm2-pkcs11 tpm2-pkcs11-tools` (Fedora). RHEL 9 and Rocky 9 have an older one that doesn't work without a PIN.
- **Linux:** the person has to be allowed to use the chip: `sudo usermod -aG tss <account>`, then they sign in to the computer again. That lets all their programs talk to the chip, also to erase it, if it has no owner password.
- **Linux:** all browsers of the person share this one key. Start them again afterwards. Firefox and Chromium as **Snap or Flatpak** can't reach the chip and get no certificate at all; the agent names them.

## Lost or stolen devices

The owner clicks **Lost or stolen** next to the device under **My device** in the portal. Administrators click **Report lost** next to it on the person's user page. In one step:

- the device can never be used again: its certificate, the device agent's credential and its browser binding stop working, and its posture becomes **blocked** ("reported lost or stolen");
- apps opened from it close;
- the owner is signed out everywhere (except the browser that reported it), because DNB can't tell which sign-ins ran on that laptop;
- the security team is alerted.

The device stays listed, marked lost, for the record; its owner can't remove it (an administrator can delete it). Reporting from the portal needs a sign-in with the authenticator app or a passkey, if the person has one, so that a stolen password can't be used to sign them out everywhere. The owner registers their new device as usual. If someone may know the password, also reset it (at your identity provider, or ask the person to change it).

Removing a device (instead of reporting it lost) also closes the apps opened from it.
