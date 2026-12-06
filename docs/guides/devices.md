# Devices

Make sure people open important apps only from computers that are in order.

**Contents:** [Build the programs](#1-build-the-programs) · [Install the agent](#2-install-the-agent) · [Decide what you require](#3-decide-what-you-require) · [Mark company computers](#4-mark-company-computers-as-managed) · [Device management and EDR](#5-connect-device-management-and-endpoint-protection) · [Certificates](#6-bind-browsers-to-devices-optional) · [Lost devices](#lost-or-stolen-devices)

You need the device agent when you have apps of **medium** sensitivity or higher, or policies that mention devices. A pilot with low-sensitivity apps works without it.

## 1. Build the programs

Releases contain only the server images. You build the two programs for people's computers yourself, once per operating system and processor type:

| Program | Who needs it |
|---|---|
| `dnb-agent` | Every computer that should be registered |
| `dnb` | People who use SSH, databases or other non-web apps |

On a computer with that operating system, with [Node.js](https://nodejs.org) 26 or later and a copy of this repository **of the version you run**:

```bash
npm ci --ignore-scripts
node scripts/build-clients.mjs        # writes dist/clients/dnb-agent and dist/clients/dnb
```

The results run on their own, without Node.js. They are about 150 MB each, because they contain it.

They aren't code-signed. Windows SmartScreen and macOS Gatekeeper may warn or block them. Sign them with your own certificate, or distribute them with your device management. Building is tested on Linux and Windows.

## 2. Install the agent

The agent only reads settings. It never changes a computer.

| System | Install | Then |
|---|---|---|
| **Linux** | Copy `dnb-agent` to `/usr/local/bin/` and `apps/agent/packaging/dnb-agent.service` to `/etc/systemd/system/` | Enroll (below), then `sudo systemctl enable --now dnb-agent` |
| **macOS** | Copy `dnb-agent` to `/usr/local/bin/` and `apps/agent/packaging/com.donotbelieve.agent.plist` to `/Library/LaunchDaemons/` | Enroll, then `sudo launchctl bootstrap system /Library/LaunchDaemons/com.donotbelieve.agent.plist` |
| **Windows** | Copy `dnb-agent.exe` to `C:\Program Files\DoNotBelieve\` | Run `apps/agent/packaging/install-windows.ps1` as administrator with the code. It enrolls and creates a scheduled task |

**Enroll.** The person signs in to the portal on that computer, opens **My device** and clicks **Get enrollment command**. The command contains a code that works once, for 10 minutes:

```bash
sudo dnb-agent enroll --url https://access.example.com --code dnbe_…
```

On Windows, pass the same address and code to the script:

```powershell
.\install-windows.ps1 -AgentPath "C:\Program Files\DoNotBelieve\dnb-agent.exe" -Url https://access.example.com -Code dnbe_…
```

The agent prints or opens a link. Opening it **in the browser on the same computer** connects that browser to the device. If it was missed, `dnb-agent claim` (with `sudo` on Linux and macOS) creates a new one.

**Many computers:** deliver the program and the service with your device management, and let each person run the enrollment command once.

**Check it:** `dnb-agent facts` shows what the computer would report, and why. `dnb-agent status` shows whether it is enrolled.

## 3. Decide what you require

**Settings → Device posture.**

| Check | At the start | If it fails |
|---|---|---|
| Managed by your IT | required | blocked |
| Disk encryption (BitLocker, FileVault, LUKS) | required | blocked |
| Endpoint protection running | required | blocked |
| Firewall | not required | warning |
| Minimum version | macOS 14.0, Windows 10.0.19045, iOS 17, Android 13 | blocked |
| Last report | within 24 hours | blocked |
| Device certificate | not required | blocked |

Changes apply at once to everyone. **During a pilot, switch off what you can't meet yet**, above all *managed*. Otherwise every newly registered computer is blocked until you mark it.

The agent recognises endpoint protection by the names of running programs. For a product it doesn't know, set `DNB_AGENT_EDR_PROCESSES=name1,name2` for the service.

## 4. Mark company computers as managed

Nobody can claim this for their own computer. Either:
- open **Devices → device** and switch on **Managed by IT**; or
- let your device management report it, as follows.

## 5. Connect device management and endpoint protection

Intune, Jamf, CrowdStrike, Defender and others can report through a signed webhook. DNB has no ready-made connection to them. You need a small script or automation that translates.

1. **Devices → MDM & EDR integrations → Add integration.** Copy the address and the secret.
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
| `device.compliance` | `device`, and any of `managed`, `compliant`, `diskEncrypted`, `osVersion` | Replaces what the agent says about these |
| `edr.status` | `device`, `edrRunning` | Endpoint protection is running or not |
| `edr.alert` | `device` or `user`, `severity`, `title`, `description` | Raises the person's risk |
| `user.risk` | `user`, `severity`, `title` | Raises the person's risk |

`device` is `{"serialNumber": "…"}` or `{"id": "dev_…"}`. The time may differ by up to 5 minutes, and each signature works once.

## 6. Bind browsers to devices (optional)

Normally a browser proves which device it is on with a cookie. With certificates, a stolen cookie is worthless on another computer. This needs Kubernetes with ingress-nginx, or another proxy that checks client certificates.

1. Export the certificate authority, with the [operator token](../multiple-organizations.md#turn-on-the-operator-api):

   ```bash
   curl -H "Authorization: Bearer $DNB_PLATFORM_TOKEN" https://access.example.com/platform/v1/device-cas.pem > ca.crt
   kubectl -n do-not-believe create secret generic dnb-device-cas --from-file=ca.crt
   ```

   Repeat this after adding an organization.
2. `helm upgrade … --set deviceMtls.enabled=true`.
3. Make sure each device's certificate is in its browsers. The agent does this by itself (see below). Check a few devices before the next step.
4. **Settings → Device posture → Require browsers to present the device certificate.**

With another proxy: let it ask for client certificates signed by this authority, pass the certificate on in a header it always overwrites, and set [`DNB_CLIENT_CERT_HEADER`](../configuration.md#traffic-and-proxies). Agents then also have to present theirs; connectors too if you set [`DNB_CONNECTOR_CERT_REQUIRED`](../connector-model.md#credentials).

Certificates are valid for 30 days and renewed by the agent. After a renewal, browsers may use the previous one for 7 more days.

### How the agent puts the certificate into browsers

`dnb-agent enroll` puts the device certificate into the browsers of the person who runs it, and the agent replaces it after every renewal. `--no-browser-cert` skips this. `dnb-agent browser-cert` does it again (for example after installing a new browser), and `dnb-agent browser-cert --off` takes the certificate out and stops doing it.

| System | Where | Notes |
|---|---|---|
| Windows | The user's personal store (`Cert:\CurrentUser\My`), key not exportable | Edge and Chrome use it; Firefox does too, unless that was turned off. The agent service runs as SYSTEM and can't reach a person's store, so after a renewal the person (or a logon script) must run `dnb-agent browser-cert`. |
| macOS | The user's login keychain | Safari, Chrome, Edge and Firefox use it. The browser asks once before it uses the key. |
| Linux | Chrome and Chromium (`~/.pki/nssdb`) and every Firefox profile | Needs `pk12util`: package `libnss3-tools` (Debian, Ubuntu) or `nss-tools` (Fedora, RHEL). Firefox with a primary password is skipped. |

When the agent runs as root (`sudo dnb-agent enroll`, and the service), it acts as the user who ran sudo. The certificate and its key are copied into the browser store, so they are only as safe as that store. Keys that stay in the TPM or Secure Enclave are planned ([design](../development/hardware-device-keys.md)).

Tested so far: Linux (Chrome and Firefox databases) and the PKCS#12 files against OpenSSL. Windows and macOS are built but not yet tested on real machines.

## Lost or stolen devices

1. **Devices → device → Revoke device.** It is cut off at once.
2. **Users → person → Revoke sessions.**
3. If someone may know the password, reset it at your identity provider.
