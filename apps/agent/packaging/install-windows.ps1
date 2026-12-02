# Windows install (run in an elevated PowerShell):
#   .\install-windows.ps1 -AgentPath "C:\Program Files\DoNotBelieve\dnb-agent.exe" -Url https://access.example.com -Code <code from the portal>
# AgentPath must be writable by administrators only (e.g. under Program Files): it runs as SYSTEM.
# State lives in %ProgramData%\DoNotBelieve\agent, owned by Administrators, ACL: SYSTEM + Administrators only.
# The directory is secured BEFORE enrollment writes the device key and token into it, and a directory a
# standard user created in advance is taken over (owner reset) so they keep no rights on it.
param(
  [Parameter(Mandatory = $true)][string]$AgentPath,
  [Parameter(Mandatory = $true)][string]$Url,
  [Parameter(Mandatory = $true)][string]$Code
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script in an elevated PowerShell.' }

$state = Join-Path $env:ProgramData 'DoNotBelieve\agent'
New-Item -ItemType Directory -Force -Path $state | Out-Null
# Owner first (an owner keeps implicit WRITE_DAC), then replace the ACL on the tree.
icacls $state /setowner '*S-1-5-32-544' /T /C | Out-Null                       # BUILTIN\Administrators
icacls $state /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /T /C | Out-Null   # SYSTEM, Administrators
$owner = (Get-Acl $state).Owner
if ($owner -notmatch 'Administrators|S-1-5-32-544') { throw "State directory owner is '$owner', expected Administrators." }

& $AgentPath enroll --url $Url --code $Code --state-dir $state
if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed.' }

# A scheduled task, not a Windows service: dnb-agent is a console program and does not answer the service
# control manager, which would stop it after 30 seconds (error 1053). The task runs as SYSTEM from boot; the
# 5-minute trigger starts it again if it ever stopped, and does nothing while it is running.
$action = New-ScheduledTaskAction -Execute $AgentPath -Argument "run --interval 300 --state-dir `"$state`""
$triggers = @(
  (New-ScheduledTaskTrigger -AtStartup),
  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5))
)
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'DoNotBelieveAgent' -Description 'Do Not Believe device agent' -Force `
  -Action $action -Trigger $triggers -Settings $settings -Principal $principal | Out-Null
Start-ScheduledTask -TaskName 'DoNotBelieveAgent'
