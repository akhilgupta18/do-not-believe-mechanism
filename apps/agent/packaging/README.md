# dnb-agent: reference device agent

Reports device posture (OS version, disk encryption, host firewall, EDR, serial) and holds the device
certificate used for mutual TLS. Read-only: it never changes system settings.

| Platform | Disk encryption | Firewall | EDR | Serial |
|---|---|---|---|---|
| Linux | root filesystem on dm-crypt/LUKS (follows LVM) | ufw, firewalld, nftables input policy drop, iptables INPUT filtering | known EDR process names (`/proc/*/comm`) | DMI (root) |
| macOS | `fdesetup status` (FileVault) | Application Firewall | `ps` | `ioreg` |
| Windows | BitLocker protection status of the system drive | `Get-NetFirewallProfile` (all profiles on; `netsh` fallback) | known EDR processes running as SYSTEM (`Get-CimInstance Win32_Process`, owner SID S-1-5-18, so a renamed program run by the user does not count) | `Win32_BIOS` |

Unknown means `false` (fail closed), with the evidence shown by `dnb-agent facts` on that computer (it is not sent).
Add EDR process names with `DNB_AGENT_EDR_PROCESSES=name1,name2`. Only processes running as root (Windows: SYSTEM) count. The Linux service unit leaves `/home` writable (`ProtectHome=no`): after each certificate renewal the agent updates the device certificate in the user's browser stores.

Enrollment: `dnb-agent enroll --url …` (shown under **My device → Install the device agent**) makes a secret of
its own and prints a portal link with its hash. Opened signed in, the portal shows a code (10 minutes) that only this
agent can redeem, with its secret; scripts use `--begin`, then `--code`. The agent generates an ECDSA P-256 key locally,
sends a CSR, and stores its state in a 0600 file. Certificates renew with a fresh key when a third of
their lifetime remains. "Managed" is never self-asserted: an admin or a signed MDM webhook attests it.

Service templates: `dnb-agent.service` (systemd), `com.donotbelieve.agent.plist` (launchd),
`install-windows.ps1` (Windows: a scheduled task that runs as SYSTEM from boot;
tested on Windows Server and macOS by `.github/workflows/agent-os.yml`). Build the program with `node scripts/build-clients.mjs`.
How to roll it out: [docs/guides/devices.md](../../../docs/guides/devices.md). Still missing: signed builds, and keys in the TPM or Secure Enclave (docs/threat-model.md R14).
