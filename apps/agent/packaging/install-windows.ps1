# Windows install (run in an elevated PowerShell):
#   .\install-windows.ps1 -AgentPath "C:\Program Files\DoNotBelieve\dnb-agent.exe" -Url https://access.example.com
# The agent prints a link: open it signed in to your portal, and type the code it shows (only this agent can use it).
# In two steps, for scripts: -Begin prints the link; then -Code <code> enrolls.
# -Person: the Windows account of whoever uses this computer (default: who is signed in at it now). The service puts the device
# certificate into their browsers, also after every renewal; they need no administrator rights.
# AgentPath must be writable by administrators only (e.g. under Program Files): it runs as SYSTEM.
# State lives in %ProgramData%\DoNotBelieve\agent; only SYSTEM and Administrators can use %ProgramData%\DoNotBelieve.
# Any user can create folders in %ProgramData%, and a program that has one open keeps its rights when they are changed
# later. So a folder that isn't already private to SYSTEM and Administrators is set aside, never taken over, and a new
# one is made with its permissions from the start. Enrollment writes the device key and token into a NEW folder inside it, and that folder then
# replaces the old one. Run it again to enroll again; if that fails, the installed agent keeps running.
param(
  [Parameter(Mandatory = $true)][string]$AgentPath,
  [Parameter(Mandatory = $true)][string]$Url,
  [string]$Code,
  [string]$Person,
  [switch]$Begin
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this script in an elevated PowerShell.' }

$taskName = 'DoNotBelieveAgent'
$root = Join-Path $env:ProgramData 'DoNotBelieve'
$state = Join-Path $root 'agent'
function Test-Link([string]$Path) { [bool]((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) }

# Owned by SYSTEM or Administrators, and nobody else may do anything there. A standard user can't make such a folder: they
# can't give a folder to Administrators.
function Test-Private([string]$Path) {
  try {
    $acl = Get-Acl -LiteralPath $Path
    $sids = @($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) + @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
    return @($sids | Where-Object { $_ -notin 'S-1-5-18', 'S-1-5-32-544' }).Count -eq 0
  } catch { return $false }
}

if (Test-Path -LiteralPath $root) {
  if (Test-Link $root) { throw "$root is a link to another folder. Remove it and run this script again." }
  if (-not (Test-Private $root)) {
    $aside = "DoNotBelieve-set-aside-$([guid]::NewGuid().ToString('N'))"
    try { Rename-Item -LiteralPath $root -NewName $aside } catch { throw "$root was made by someone else and is in use. Restart the computer and run this script again. ($_)" }
    Write-Warning "$root was not made by this script. It is now $(Join-Path $env:ProgramData $aside): look at it, then delete it."
  }
}
if (-not (Test-Path -LiteralPath $root)) {
  $security = New-Object Security.AccessControl.DirectorySecurity
  $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')      # SYSTEM and Administrators, nothing inherited
  if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::CreateDirectory($security, $root) | Out-Null }
  else { [IO.Directory]::CreateDirectory($root, $security) | Out-Null }
}
# Checked at the end too: someone else may have made it in between.
if ((Test-Link $root) -or -not (Test-Private $root)) { throw "$root is not private to SYSTEM and Administrators: $((Get-Acl -LiteralPath $root).Sddl)" }

# The agent's secret for a started enrollment waits here (private, like the rest of $root) until the code comes.
$pending = Join-Path $root 'agent-enrolling'
if ($Begin) {
  if (Test-Path -LiteralPath $pending) { & cmd.exe /d /c rmdir /s /q "$pending" }
  New-Item -ItemType Directory -Path $pending | Out-Null
  & $AgentPath enroll --url $Url --begin --state-dir $pending
  if ($LASTEXITCODE -ne 0) { & cmd.exe /d /c rmdir /s /q "$pending"; throw 'Could not start the enrollment.' }
  exit 0
}

$who = @()
if (-not $Person) { $Person = (Get-CimInstance Win32_ComputerSystem).UserName }       # signed in at the computer itself
if ($Person) { $who = @('--person', $Person) }
else { Write-Warning 'Nobody is signed in at this computer, so it is not known whose browsers need the device certificate. Afterwards run, as administrator: dnb-agent browser-cert --person <their account>' }

$id = [guid]::NewGuid().ToString('N')
$new = Join-Path $root "agent-new-$id"
New-Item -ItemType Directory -Path $new | Out-Null
if ($Code) {
  if (-not (Test-Path -LiteralPath "$pending\enrollment.json")) { Remove-Item -LiteralPath $new -Recurse -Force; throw 'Run this script with -Begin first: it prints the link that gives the code.' }
  Copy-Item -LiteralPath "$pending\enrollment.json" -Destination $new
  & $AgentPath enroll --url $Url --code $Code --state-dir $new @who
} else {
  & $AgentPath enroll --url $Url --state-dir $new @who      # prints the link, then asks for the code
}
# Enrolled means a state file: without a console to type the code into, the agent only prints the link and exits.
$enrolled = ($LASTEXITCODE -eq 0) -and (Test-Path -LiteralPath "$new\state.json")
if (Test-Path -LiteralPath $pending) { & cmd.exe /d /c rmdir /s /q "$pending" }   # one try per link: a new one after a failure
if (-not $enrolled) {
  Remove-Item -LiteralPath $new -Recurse -Force
  throw $(if ($Code) { 'Enrollment failed.' } else { 'Enrollment failed. Without a console, run this script with -Begin, open the link, then run it with -Code <code>.' })
}

# An agent that is already running holds its old credential in memory: stop it before the swap.
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName $taskName
  for ($i = 0; $i -lt 30 -and (Get-ScheduledTask -TaskName $taskName).State -eq 'Running'; $i++) { Start-Sleep -Seconds 1 }
}
if (Test-Path -LiteralPath $state) {
  # The old device's certificate leaves the person's browsers, or they may go on presenting it. Only the old state knows which one.
  & $AgentPath browser-cert --off --state-dir $state | Out-Host
  if ($LASTEXITCODE -ne 0) { Write-Warning 'The certificate of the earlier enrollment could not be taken out of the browsers. Delete it by hand: certmgr.msc, Personal, Certificates.' }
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
