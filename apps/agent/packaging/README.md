# dnb-agent: reference device agent

Reports device posture (OS version, disk encryption, host firewall, EDR, serial) and holds the device
certificate used for mutual TLS. It never changes system settings, but it runs
as root (Windows: SYSTEM) and is not isolated from the computer: see R34 in the [threat model](../../../docs/threat-model.md).

| Platform | Disk encryption | Firewall | EDR | Serial |
|---|---|---|---|---|
| Linux | root filesystem on dm-crypt/LUKS (follows LVM) | the rules in the kernel (nftables, iptables; so also ufw and firewalld): would a new connection from outside be let in, over IPv4 or IPv6? | known EDR process names (`/proc/*/comm`) | DMI (root) |
| macOS | `fdesetup status` (FileVault) | Application Firewall | `ps` | `ioreg` |
| Windows | BitLocker protection status of the system drive | `Get-NetFirewallProfile` (all profiles on; `netsh` fallback) | known EDR processes running as SYSTEM (`Get-CimInstance Win32_Process`, owner SID S-1-5-18, so a renamed program run by the user does not count) | `Win32_BIOS` |

Unknown means `false` (fail closed), with the evidence shown by `dnb-agent facts` on that computer (it is not sent).
Add EDR process names with `DNB_AGENT_EDR_PROCESSES=name1,name2`. Only processes running as root (Windows: SYSTEM) count. The Linux service unit leaves `/home` writable (`ProtectHome=no`): after each certificate renewal the agent updates the device certificate in the user's browser stores.

Enrollment: `dnb-agent enroll --url …` (shown under **My device → Install the device agent**) makes a secret of
its own and prints a portal link with its hash. Opened signed in, the portal shows a code (10 minutes) that only this
agent can redeem, with its secret; scripts use `--begin`, then `--code`. An ECDSA P-256 key is made in the computer's security chip
where there is one (else by Windows, or in a file); the agent sends a CSR, and stores its state in a 0600 file. Certificates renew with a fresh key when a third of
their lifetime remains. "Managed" is never self-asserted: an admin, Intune or Jamf, or a signed MDM webhook attests it.

Service templates: `dnb-agent.service` (systemd), `com.donotbelieve.agent.plist` (launchd),
`install-windows.ps1` (Windows: a scheduled task that runs as SYSTEM from boot;
tested on Windows Server and macOS by `.github/workflows/agent-os.yml`). Build the program with `node scripts/build-clients.mjs`.
How to roll it out: [docs/guides/devices.md](../../../docs/guides/devices.md). Still missing: signed builds, and the chip's own proof that a key is in it ([threat model](../../../docs/threat-model.md), R14 and R31).
