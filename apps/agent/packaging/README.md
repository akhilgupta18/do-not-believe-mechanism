# dnb-agent: reference device agent

Reports device posture (OS version, disk encryption, host firewall, EDR, serial) and holds the device
certificate used for mutual TLS. Read-only: it never changes system settings.

| Platform | Disk encryption | Firewall | EDR | Serial |
|---|---|---|---|---|
| Linux | root filesystem on dm-crypt/LUKS (follows LVM) | ufw, firewalld, nftables input policy drop, iptables INPUT filtering | known EDR process names (`/proc/*/comm`) | DMI (root) |
| macOS | `fdesetup status` (FileVault) | Application Firewall | `ps` | `ioreg` |
| Windows | BitLocker protection status of the system drive | `Get-NetFirewallProfile` (all profiles on; `netsh` fallback) | `tasklist` | `Win32_BIOS` |

Unknown means `false` (fail closed), with the evidence shown by `dnb-agent facts` and sent on each check-in.
Add EDR process names with `DNB_AGENT_EDR_PROCESSES=name1,name2`.

Enrollment: in the portal, **My device → Install the device agent** shows a one-time command
(`dnb-agent enroll --url … --code …`, valid 10 minutes). The agent generates an ECDSA P-256 key locally,
sends a CSR, and stores its state in a 0600 file. Certificates renew with a fresh key when a third of
their lifetime remains. "Managed" is never self-asserted: an admin or a signed MDM webhook attests it.

Service templates: `dnb-agent.service` (systemd), `com.donotbelieve.agent.plist` (launchd),
`install-windows.ps1` (Windows: a scheduled task that runs as SYSTEM from boot;
tested on Windows Server by `.github/workflows/agent-windows.yml`). Build the program with `node scripts/build-clients.mjs`.
How to roll it out: [docs/guides/devices.md](../../../docs/guides/devices.md). Still missing: signed builds, and keys in the TPM or Secure Enclave (docs/threat-model.md R14).
