# Windows install (run in an elevated PowerShell):
#   .\install-windows.ps1 -AgentPath "C:\Program Files\DoNotBelieve\dnb-agent.exe" -Url https://access.example.com
# The agent prints a link: open it signed in to your portal, and type the code it shows (only this agent can use it).
# In two steps, for scripts: -Begin prints the link; then -Code <code> enrolls.
# -Person: the Windows account of whoever uses this computer (default: who is signed in at it now). The service puts the device
# certificate into their browsers, also after every renewal; they need no administrator rights.
# -Publisher: the program must be signed (Authenticode) by this name, or by the certificate with this thumbprint. The released program isn't
# signed: this is for organizations that sign it with their own certificate.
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
  [string]$Publisher,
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

# This script is about to run the program as administrator, and Windows will run it as SYSTEM from then on. So before it is started for the
# first time: only administrators may change it, or a folder on the way to it. The agent asks the same when it enrolls
# (ownProgram.ts), but a program that was exchanged wouldn't. What can't be found out stops the installation, too.
function Assert-OnlyAdministrators([string]$Path) {
  $sidType = [Security.Principal.SecurityIdentifier]
  $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
  # What an administrator copied may belong to their own account.
  try {
    $name = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    foreach ($m in @(([ADSI]"WinNT://./$name,group").Invoke('Members'))) {
      $trusted += (New-Object Security.Principal.SecurityIdentifier (([byte[]]$m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)), 0)).Value
    }
  } catch { }       # fewer accounts are trusted then
  $replace = 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000      # delete in it, delete, change rights, take over, everything
  $create = 0x2 -bor 0x4 -bor 0x40000000                                       # write, add files: counts for the program and its own folder
  $depth = 0
  for ($p = $Path; $p; $p = [IO.Path]::GetDirectoryName($p)) {
    try {
      if (Test-Link $p) { throw 'it is a link' }
      $acl = Get-Acl -LiteralPath $p
      $owner = $acl.GetOwner($sidType).Value
      $rules = @($acl.GetAccessRules($true, $true, $sidType))
    } catch { throw "It could not be checked who may change ${p}: $_" }
    $bad = $replace
    if ($depth -le 1) { $bad = $replace -bor $create }
    $open = @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and -not ([int]$_.PropagationFlags -band 2) -and $_.IdentityReference.Value -notin $trusted -and ([int]$_.FileSystemRights -band $bad) })
    if ($owner -notin $trusted -or $open.Count) {
      throw "Others than administrators may change $p. The agent runs as SYSTEM, so they could take over the computer. Copy it to C:\Program Files\DoNotBelieve and run this script again."
    }
    $depth++
  }
}
if (-not (Test-Path -LiteralPath $AgentPath -PathType Leaf)) { throw "There is no program at $AgentPath." }
$AgentPath = (Resolve-Path -LiteralPath $AgentPath).ProviderPath
Assert-OnlyAdministrators $AgentPath
# Before it is started for the first time. Nobody else can exchange it afterwards (above).
if ($PSBoundParameters.ContainsKey('Publisher')) {
  $signature = Get-AuthenticodeSignature -LiteralPath $AgentPath
  $signer = $signature.SignerCertificate
  $names = if ($signer) { @($signer.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false), $signer.Thumbprint) } else { @() }
  if ($signature.Status -ne 'Valid') { throw "$AgentPath has no valid signature ($($signature.Status)): it was not installed." }
  if (-not $Publisher -or $names -notcontains $Publisher) { throw "$AgentPath is signed by '$($names[0])', not by '$Publisher': it was not installed." }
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
  # The agent's own second command is left out: here the second step is this script.
  & $AgentPath enroll --url $Url --begin --state-dir $pending | Where-Object { $_ -notmatch '^Then run: ' }
  if ($LASTEXITCODE -ne 0) { & cmd.exe /d /c rmdir /s /q "$pending"; throw 'Could not start the enrollment.' }
  # Not inside the text below: the PowerShell of Windows (5.1) can't read `" within $( ) there.
  $forPerson = if ($Person) { " -Person `"$Person`"" } else { '' }
  if ($Publisher) { $forPerson += " -Publisher `"$Publisher`"" }
  Write-Output "Then run: & `"$PSCommandPath`" -AgentPath `"$AgentPath`" -Url $Url -Code <the code the portal shows>$forPerson"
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

# The computer's own key is with Windows or in its chip; a state folder has only its name. One that is given up must not stay behind.
function Remove-DeviceKey([string]$folder) {
  try {
    $ref = (Get-Content -LiteralPath "$folder\state.json" -Raw | ConvertFrom-Json).keyPem
    if ($ref -notmatch '^cng:(DoNotBelieve-device-(tpm-)?[0-9a-f]{24})$') { return }
    $provider = if ($Matches[2]) { 'Microsoft Platform Crypto Provider' } else { 'Microsoft Software Key Storage Provider' }
    [Security.Cryptography.CngKey]::Open($Matches[1], (New-Object Security.Cryptography.CngProvider($provider)), [Security.Cryptography.CngKeyOpenOptions]::MachineKey).Delete()
  } catch { Write-Warning "The key of an enrollment that is no longer used could not be deleted: $_" }
}

# An agent that is already running holds its old credential in memory: it has to be gone before the swap, whoever started it. The task is
# switched off meanwhile, or its 5-minute trigger could start one in between.
$leaf = Split-Path -Leaf $AgentPath
function Get-RunningAgent { @(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq $leaf -and $_.CommandLine -match '\srun(\s|$)' }) }
$installed = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($installed) {
  Disable-ScheduledTask -TaskName $taskName | Out-Null
  Stop-ScheduledTask -TaskName $taskName
}
for ($i = 0; $i -lt 30; $i++) {
  $old = @(Get-RunningAgent)
  if (-not $old.Count -and (-not $installed -or (Get-ScheduledTask -TaskName $taskName).State -ne 'Running')) { break }
  # Asked for ten seconds, then ended.
  if ($i -ge 10) { $old | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
  Start-Sleep -Seconds 1
}
if (@(Get-RunningAgent).Count -or ($installed -and (Get-ScheduledTask -TaskName $taskName).State -eq 'Running')) {
  # Nothing is swapped: the agent that is installed goes on as before.
  if ($installed) { Enable-ScheduledTask -TaskName $taskName | Out-Null }
  Remove-DeviceKey $new
  Remove-Item -LiteralPath $new -Recurse -Force
  throw 'The agent that is running could not be stopped, so nothing was changed. Restart the computer, run this script again, and delete the device that was just made in the portal.'
}
if (Test-Path -LiteralPath $state) {
  $chip = try { [bool](Get-Content -LiteralPath "$state\state.json" -Raw | ConvertFrom-Json).browserTpm } catch { $false }
  if ($chip) { Write-Warning "The browsers' key was in the security chip; the new one is not. To put it there again, run as administrator: dnb-agent browser-cert --tpm" }
  # The old device's certificate leaves the person's browsers, or they may go on presenting it. Only the old state knows which one.
  & $AgentPath browser-cert --off --state-dir $state | Out-Host
  if ($LASTEXITCODE -ne 0) { Write-Warning 'The certificate of the earlier enrollment could not be taken out of the browsers. Delete it by hand: certmgr.msc, Personal, Certificates.' }
  Remove-DeviceKey $state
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
# With all rights of SYSTEM: Windows refuses a SYSTEM task that names the ones it needs (RequiredPrivileges, "unexpected node"; tried in every
# spelling on Windows Server). Fewer rights need a signed Windows service (docs/threat-model.md, R34).
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $taskName -Description 'Do Not Believe device agent' -Force `
  -Action $action -Trigger $triggers -Settings $settings -Principal $principal | Out-Null
Start-ScheduledTask -TaskName $taskName
