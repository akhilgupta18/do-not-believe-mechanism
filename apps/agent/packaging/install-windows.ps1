# Windows install (run in an elevated PowerShell):
#   .\install-windows.ps1 -AgentPath "C:\Program Files\DoNotBelieve\dnb-agent.exe" -Url https://access.example.com -Code <code from the portal>
# AgentPath must be writable by administrators only (e.g. under Program Files): it runs as SYSTEM.
# State lives in %ProgramData%\DoNotBelieve\agent; only SYSTEM and Administrators can use %ProgramData%\DoNotBelieve.
# Any user can create folders in %ProgramData%, so nothing that was there before is trusted: the parent folder is
# locked first, enrollment writes the device key and token into a NEW folder inside it, and that folder then
# replaces the old one. Run it again with a new code to enroll again; if that fails, the installed agent keeps running.
param(
  [Parameter(Mandatory = $true)][string]$AgentPath,
  [Parameter(Mandatory = $true)][string]$Url,
  [Parameter(Mandatory = $true)][string]$Code
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script in an elevated PowerShell.' }

$taskName = 'DoNotBelieveAgent'
$root = Join-Path $env:ProgramData 'DoNotBelieve'
$state = Join-Path $root 'agent'
function Set-RootAcl([string[]]$Arguments) {
  & icacls.exe $root @Arguments | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "Could not secure $root (icacls $Arguments)." }
}
function Test-Link([string]$Path) { [bool]((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) }

New-Item -ItemType Directory -Force -Path $root | Out-Null
if (Test-Link $root) { throw "$root is a link to another folder. Remove it and run this script again." }
Set-RootAcl '/setowner', '*S-1-5-32-544'      # Administrators. Owner first: an owner can always change the permissions
Set-RootAcl '/reset'                          # drops every explicit entry (/grant:r only replaces those of the accounts it names)
Set-RootAcl '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F'   # SYSTEM, Administrators
$acl = Get-Acl -LiteralPath $root
$sids = @($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) + @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
if ((Test-Link $root) -or @($sids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' }).Count) { throw "$root is not private to SYSTEM and Administrators: $($acl.Sddl)" }

$id = [guid]::NewGuid().ToString('N')
$new = Join-Path $root "agent-new-$id"
New-Item -ItemType Directory -Path $new | Out-Null
& $AgentPath enroll --url $Url --code $Code --state-dir $new
if ($LASTEXITCODE -ne 0) {
  Remove-Item -LiteralPath $new -Recurse -Force
  throw 'Enrollment failed.'
}

# An agent that is already running holds its old credential in memory: stop it before the swap.
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $taskName
  for ($i = 0; $i -lt 30 -and (Get-ScheduledTask -TaskName $taskName).State -eq 'Running'; $i++) { Start-Sleep -Seconds 1 }
}
if (Test-Path -LiteralPath $state) {
  $old = "agent-old-$id"
  Rename-Item -LiteralPath $state -NewName $old
  & cmd.exe /d /c rmdir /s /q "$root\$old"      # removes links themselves, never what they point to
  if (Test-Path -LiteralPath "$root\$old") { Write-Warning "Could not delete the previous state in $root\$old. Delete it by hand." }
}
Rename-Item -LiteralPath $new -NewName 'agent'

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
Register-ScheduledTask -TaskName $taskName -Description 'Do Not Believe device agent' -Force `
  -Action $action -Trigger $triggers -Settings $settings -Principal $principal | Out-Null
Start-ScheduledTask -TaskName $taskName
