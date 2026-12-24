# End-to-end test of apps/agent/packaging/install-windows.ps1 on a real Windows machine (elevated Windows PowerShell).
# Needs a disposable machine: it installs the agent, creates a local user and writes to %ProgramData%\DoNotBelieve.
#   .\tests\windows\install.ps1 -AgentExe <dnb-agent.exe>
param([Parameter(Mandatory = $true)][string]$AgentExe)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$installer = Join-Path $repo 'apps\agent\packaging\install-windows.ps1'
$taskName = 'DoNotBelieveAgent'
$root = Join-Path $env:ProgramData 'DoNotBelieve'
$state = Join-Path $root 'agent'
$script:failures = 0
function Check([string]$what, [bool]$ok, [string]$detail = '') {
  if ($ok) { Write-Host "ok    $what" } else { $script:failures++; Write-Host "FAIL  $what  $detail" }
}
function Wait-For([int]$seconds, [scriptblock]$condition) {
  $end = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $end) { if (& $condition) { return $true }; Start-Sleep -Seconds 1 }
  return $false
}
function Agents { Get-CimInstance Win32_Process -Filter "Name='dnb-agent.exe'" }   # callers wrap it in @(): a function unrolls arrays
function CheckIns([string]$token) { @(Get-Content "$work\requests.log" -ErrorAction SilentlyContinue | Where-Object { $_ -eq "/api/device-agent/checkin 200 $($token.Substring($token.Length - 8))" }).Count }
function Token { (Get-Content "$state\state.json" -Raw | ConvertFrom-Json).token }
function Check-Private([string]$when) {
  foreach ($item in @(Get-Item $root) + @(Get-ChildItem $root -Recurse -Force)) {
    $acl = Get-Acl $item.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $others = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544' })
    Check "$when`: only SYSTEM and Administrators can use $($item.FullName)" ($others.Count -eq 0 -and $owner -in 'S-1-5-18', 'S-1-5-32-544') "owner $owner; $($acl.Sddl)"
  }
}

$work = Join-Path $env:TEMP "dnb-install-$PID"
New-Item -ItemType Directory -Path $work | Out-Null
$exe = 'C:\Program Files\DoNotBelieve\dnb-agent.exe'
New-Item -ItemType Directory -Force -Path (Split-Path $exe) | Out-Null
Copy-Item $AgentExe $exe

$api = Start-Process node -ArgumentList '--import', 'tsx', 'tests/agent-os/control-plane.ts', "`"$work`"" -WorkingDirectory $repo -PassThru -NoNewWindow `
  -RedirectStandardOutput "$work\api.out" -RedirectStandardError "$work\api.err"
try {
  if (-not (Wait-For 120 { Test-Path "$work\ready.json" })) { throw "The control plane did not start: $(Get-Content "$work\api.err" -Raw)" }
  $cp = Get-Content "$work\ready.json" -Raw | ConvertFrom-Json
  # As the person does it: the installer (-Begin) prints the agent's link, they open it in the portal, it shows the code.
  function Code-For([string]$user) {
    $out = & $installer -AgentPath $exe -Url $cp.url -Begin | Out-String
    $m = [regex]::Match($out, 'https?://\S+/portal/device\?enroll=[A-Za-z0-9_-]{43}')
    if (-not $m.Success) { throw "The installer printed no link: $out" }
    $r = Invoke-RestMethod -Method Post -Uri "$($cp.control)/code" -Body (@{ user = $user; link = $m.Value } | ConvertTo-Json)
    if ($r.status -ne 201) { throw "The portal gave no code: $($r | ConvertTo-Json -Compress)" }
    $r.body.code
  }

  # A standard user prepared the folders in advance: they own them and gave everyone explicit rights.
  $plantPassword = "Pl4nt-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
  net user dnbplant $plantPassword /add | Out-Null
  New-Item -ItemType Directory -Force -Path $state | Out-Null
  Set-Content "$state\planted.txt" 'planted'
  icacls $root /grant '*S-1-1-0:(OI)(CI)F' 'dnbplant:(OI)(CI)F' | Out-Null
  icacls $state /grant '*S-1-1-0:(OI)(CI)F' 'dnbplant:(OI)(CI)F' | Out-Null
  icacls "$state\planted.txt" /grant '*S-1-1-0:F' 'dnbplant:F' | Out-Null
  icacls $root /setowner dnbplant /T | Out-Null
  $outside = Join-Path $work 'outside'
  New-Item -ItemType Directory -Path $outside | Out-Null
  Set-Content "$outside\keep.txt" 'keep'
  $outsideAcl = (Get-Acl "$outside\keep.txt").Sddl
  New-Item -ItemType Junction -Path "$state\link" -Target $outside | Out-Null

  # They also keep the folder open, with the right to change its permissions: Windows checks that only when it is opened.
  Add-Type -Namespace DnbTest -Name Native -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);'
  $held = [DnbTest.Native]::CreateFile($root, 0x00040000, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
  Check 'the planted folder is held open' (-not $held.IsInvalid)

  $firstCode = Code-For 'alice'
  & $installer -AgentPath $exe -Url $cp.url -Code $firstCode
  Check-Private 'first install'
  $first = Token
  Check 'nothing planted is left in the state folder' (@(Get-ChildItem $root -Recurse -Force | Where-Object { $_.Name -notin 'agent', 'state.json' }).Count -eq 0) "$(Get-ChildItem $root -Recurse -Force -Name)"
  $aside = @(Get-ChildItem $env:ProgramData -Directory -Filter 'DoNotBelieve-set-aside-*')
  Check 'the planted folder was set aside, not taken over' ($aside.Count -eq 1 -and (Test-Path "$($aside[0].FullName)\agent\planted.txt")) "$($aside.Count) folders"
  $held.Close()
  Check 'a planted link is not followed' ((Test-Path "$outside\keep.txt") -and (Get-Acl "$outside\keep.txt").Sddl -eq $outsideAcl)
  $task = Get-ScheduledTask -TaskName $taskName
  Check 'the task runs as SYSTEM' ($task.Principal.UserId -in 'SYSTEM', 'S-1-5-18', 'NT AUTHORITY\SYSTEM') $task.Principal.UserId
  Check 'the task has no time limit' ($task.Settings.ExecutionTimeLimit -in 'PT0S', '', $null) $task.Settings.ExecutionTimeLimit
  Check 'the task starts at boot' (@($task.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger' }).Count -eq 1)
  Check 'the agent checks in from the task' (Wait-For 90 { (CheckIns $first) -ge 1 }) (Get-Content "$work\requests.log" -Raw)
  $running = @(Agents)
  Check 'one agent process runs' ($running.Count -eq 1) "$($running.Count) processes"
  if ($running.Count) {
    $who = Invoke-CimMethod -InputObject $running[0] -MethodName GetOwnerSid
    Check 'the agent process is SYSTEM' ($who.Sid -eq 'S-1-5-18') $who.Sid
  }
  Start-Sleep -Seconds 45   # a console program registered as a service would be stopped after 30 seconds
  Check 'the agent keeps running' (@(Agents).Count -eq 1 -and @(Agents)[0].ProcessId -eq $running[0].ProcessId)

  # A failed enrollment (the code was used already, and was for another link) changes nothing.
  $refused = $false
  & $installer -AgentPath $exe -Url $cp.url -Begin | Out-Null
  try { & $installer -AgentPath $exe -Url $cp.url -Code $firstCode } catch { $refused = "$_" -match 'Enrollment failed' }
  Check 'a used code is refused' $refused
  Check 'a failed enrollment leaves the installed agent running' ((Token) -eq $first -and @(Agents).Count -eq 1 -and @(Agents)[0].ProcessId -eq $running[0].ProcessId)
  Check 'a failed enrollment leaves nothing behind' (@(Get-ChildItem $root -Force).Count -eq 1) "$(Get-ChildItem $root -Force -Name)"

  # Installing again (a new enrollment) must replace the running agent, which holds the old credential in memory.
  $firstSha = (node tests/agent-os/check.mjs cert "$state\state.json").Trim()
  & $installer -AgentPath $exe -Url $cp.url -Code (Code-For 'bob')
  $second = Token
  Check 'installing again enrolls again' ($second -ne $first)
  Check 'the first device''s certificate left the store' ($firstSha -and -not (Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $firstSha })) $firstSha
  Check 'the agent checks in with the new credential' (Wait-For 60 { (CheckIns $second) -ge 1 }) (Get-Content "$work\requests.log" -Raw)
  Check 'one agent process runs after installing again' (@(Agents).Count -eq 1) "$(@(Agents).Count) processes"
  Check-Private 'second install'

  # A crashed agent comes back with the 5-minute trigger.
  Agents | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
  Check 'the agent is stopped' (Wait-For 10 { @(Agents).Count -eq 0 })
  Check 'a stopped agent is started again within 5 minutes' (Wait-For 330 { @(Agents).Count -eq 1 })

  # The arguments exactly as written here; everything it says is in $script:heard. Always one number.
  function Say([string]$arguments) {
    $p = Start-Process $exe -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput "$work\say.out" -RedirectStandardError "$work\say.err"
    $null = $p.Handle      # keeps the exit code readable
    $ended = $p.WaitForExit(120000)
    if (-not $ended) { $p.Kill() }
    $script:heard = "$(Get-Content "$work\say.out" -Raw)$(Get-Content "$work\say.err" -Raw)"
    if ($ended) { return $p.ExitCode } else { return -1 }
  }

  # The device certificate in a person's store. By hand first: an administrator, for themselves.
  $sha = (node tests/agent-os/check.mjs cert "$state\state.json").Trim()
  $me = [Security.Principal.WindowsIdentity]::GetCurrent()
  function In-My-Store { Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $sha } }
  $null = Say "browser-cert --off --state-dir `"$state`""      # the installer put it there already
  Check 'the store is empty before' ($null -eq (In-My-Store)) $script:heard
  $code = Say "browser-cert --state-dir `"$state`" --person `"$($me.Name)`""
  $out = $script:heard
  Write-Host $out
  $cert = In-My-Store
  Check 'dnb-agent browser-cert puts the service''s certificate into the person''s store' ($code -eq 0 -and $null -ne $cert -and $cert.HasPrivateKey) "exit ${code}: $out"
  & $exe browser-cert --off --state-dir $state | Out-Null
  Check 'browser-cert --off takes it out' ($null -eq (In-My-Store))
  Check 'an account that doesn''t exist is refused' ((Say "browser-cert --state-dir `"$state`" --person nobody-here") -eq 2) $script:heard

  # Now as the service does it after a renewal: SYSTEM, for the person signed in at the computer, through the Task Scheduler.
  $console = (Get-CimInstance Win32_ComputerSystem).UserName
  Write-Host "note  signed in at the computer: $(if ($console) { $console } else { '(nobody)' })"
  function As-System([string]$arguments) {
    $n = "DnbTest-$([guid]::NewGuid().ToString('N'))"
    Register-ScheduledTask -TaskName $n -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/d /c `"`"$exe`" $arguments > `"$work\system.out`" 2>&1`"") -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest) | Out-Null
    Start-ScheduledTask -TaskName $n
    $null = Wait-For 90 { (Get-ScheduledTaskInfo -TaskName $n).LastTaskResult -notin 267009, 267011, 267045 }
    $code = (Get-ScheduledTaskInfo -TaskName $n).LastTaskResult
    Unregister-ScheduledTask -TaskName $n -Confirm:$false
    return $code
  }
  if ($console -and $console -eq $me.Name) {
    $code = As-System "browser-cert --state-dir `"$state`" --person $($me.User.Value)"
    $cert = In-My-Store
    Check 'the service (SYSTEM) puts it into the store of the person who is signed in' ($code -eq 0 -and $null -ne $cert -and $cert.HasPrivateKey) "exit $code; $(Get-Content "$work\system.out" -Raw)"
    $exportable = $true; try { $null = $cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'x') } catch { $exportable = $false }
    Check 'and the key can''t be taken out again' (-not $exportable)
    $code = As-System "browser-cert --off --state-dir `"$state`""
    Check 'the service takes it out again' ($code -eq 0 -and $null -eq (In-My-Store)) "exit $code; $(Get-Content "$work\system.out" -Raw)"
  } else { $script:failures++; Write-Host 'FAIL  nobody is signed in at this machine, so the service''s way to a person''s store was not tested' }

  # A standard user, without administrator rights. They have no session of their own on this machine, so the service says "later"; what
  # it prepared for them is copied and used with their rights, as the task would.
  $credential = New-Object System.Management.Automation.PSCredential('dnbplant', (ConvertTo-SecureString $plantPassword -AsPlainText -Force))
  $plant = (New-Object Security.Principal.NTAccount('dnbplant')).Translate([Security.Principal.SecurityIdentifier]).Value
  function As-Plant([string]$file, [string]$arguments) {
    $p = Start-Process $file -ArgumentList $arguments -Credential $credential -LoadUserProfile -WorkingDirectory 'C:\' -PassThru -RedirectStandardOutput "$work\user.out" -RedirectStandardError "$work\user.err"
    $null = $p.Handle      # keeps the exit code readable
    if (-not $p.WaitForExit(60000)) { $p.Kill(); return 'timeout' }
    return $p.ExitCode
  }
  $prepare = Start-Process $exe -ArgumentList "browser-cert --state-dir `"$state`" --person dnbplant" -PassThru -NoNewWindow -RedirectStandardOutput "$work\later.out" -RedirectStandardError "$work\later.err"
  $given = Join-Path 'C:\Users\Public' "dnb-given-$PID"
  $folder = $null
  $caught = Wait-For 30 { $script:folder = Get-ChildItem $state -Directory -Filter 'browser-*' -ErrorAction SilentlyContinue | Select-Object -First 1; $script:folder -and (Test-Path "$($script:folder.FullName)\request.json") -and @((Get-Acl "$($script:folder.FullName)\request.json").Access).Count -ge 3 }
  if ($caught) {
    $folder = $script:folder
    $who = @((Get-Acl $folder.FullName).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { "$($_.IdentityReference.Value)=$($_.FileSystemRights)" })
    Check 'what is prepared can be read by that person, and by nobody else but SYSTEM and Administrators' (@($who | Where-Object { $_ -notmatch '^S-1-5-(18|32-544)=' }).Count -eq 1 -and @($who | Where-Object { $_ -match "^$plant=Read" }).Count -eq 1) ($who -join '; ')
    # The folder first, with its rights: what is copied into it takes them over.
    New-Item -ItemType Directory -Path $given | Out-Null
    icacls $given /inheritance:r /grant "*${plant}:(OI)(CI)R" '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    Copy-Item "$($folder.FullName)\*" $given
    Check 'the whole of what was prepared was copied for the next check' ((Test-Path "$given\request.json") -and (Test-Path "$given\device.p12")) "$(Get-ChildItem $given -Name)"
  }
  Check 'the service prepared the certificate for the standard user' $caught (Get-Content "$work\later.err" -Raw)
  $prepare.WaitForExit(90000) | Out-Null
  Check 'someone who isn''t signed in gets it later' ("$(Get-Content "$work\later.out" -Raw)" -match 'not signed in') "$(Get-Content "$work\later.out" -Raw)$(Get-Content "$work\later.err" -Raw)"
  Check 'and nothing stays behind' (@(Get-ChildItem $state -Directory -Filter 'browser-*').Count -eq 0)
  Check 'the service remembers to try again' ($null -ne (Get-Content "$state\state.json" -Raw | ConvertFrom-Json).browserPending)
  if ($caught) {
    $code = As-Plant $exe "import-browser-cert --from `"$given`""
    Check 'a standard user can take it into their store without administrator rights' ($code -eq 0) "exit $code; $(Get-Content "$work\user.err" -Raw)$(Get-Content "$work\user.out" -Raw)"
    if ($code -ne 0) { icacls $given /T | Write-Host }      # may they read it at all?
    $code = As-Plant 'powershell.exe' "-NoProfile -Command `"(Get-ChildItem Cert:\CurrentUser\My | Where-Object HasPrivateKey).Thumbprint`""
    Check 'and it is there, with its key' ("$(Get-Content "$work\user.out" -Raw)" -match $sha) "$(Get-Content "$work\user.out" -Raw)$(Get-Content "$work\user.err" -Raw)"
    Remove-Item $given -Recurse -Force
  }
  $code = As-Plant $exe 'browser-cert'
  $said = "$(Get-Content "$work\user.err" -Raw)"
  Check 'a standard user still can''t read the service''s key, and is told what happens' ($code -eq 1 -and $said -match 'kept for administrators' -and $said -match '--person') "exit ${code}: $said"
  & $exe browser-cert --state-dir $state --person $me.Name | Out-Null

  # A folder that somebody else made: enrolling by hand into it would give its owner the key.
  $trap = Join-Path $env:ProgramData "dnb-trap-$PID"
  New-Item -ItemType Directory -Path $trap | Out-Null
  icacls $trap /grant 'dnbplant:(OI)(CI)F' | Out-Null
  icacls $trap /setowner dnbplant | Out-Null
  $code = Say "enroll --url $($cp.url) --begin --state-dir `"$trap`""
  $said = $script:heard
  Check 'a folder that belongs to someone else is refused' ($code -ne 0 -and $said -match 'belongs to another account' -and @(Get-ChildItem $trap -Force).Count -eq 0) "exit ${code}: $said"
  $mine = Join-Path $env:ProgramData "dnb-mine-$PID"
  & $exe enroll --url $cp.url --begin --state-dir $mine | Out-Null
  $others = @((Get-Acl $mine).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544', $me.User.Value })
  Check 'a new folder is private to this account, SYSTEM and Administrators' ($LASTEXITCODE -eq 0 -and $others.Count -eq 0) (Get-Acl $mine).Sddl
  Remove-Item $trap, $mine -Recurse -Force -ErrorAction SilentlyContinue

  # What the agent relies on: Windows' own value for a drive is 1 only while BitLocker protects it, not while it is suspended.
  if (Get-Command Enable-BitLocker -ErrorAction SilentlyContinue) {
    $vhd = Join-Path $work 'bitlocker.vhd'
    "create vdisk file=`"$vhd`" maximum=300 type=expandable`nselect vdisk file=`"$vhd`"`nattach vdisk`ncreate partition primary`nformat fs=ntfs quick`nassign letter=V" | Set-Content "$work\vhd.txt"
    diskpart /s "$work\vhd.txt" | Out-Null
    try {
      function Protection { "$((New-Object -ComObject Shell.Application).NameSpace('V:').Self.ExtendedProperty('System.Volume.BitLockerProtection'))" }
      Enable-BitLocker -MountPoint 'V:' -PasswordProtector -Password (ConvertTo-SecureString $plantPassword -AsPlainText -Force) -UsedSpaceOnly | Out-Null
      Check 'BitLocker on: Windows says 1' (Wait-For 120 { (Protection) -eq '1' }) (Protection)
      Suspend-BitLocker -MountPoint 'V:' | Out-Null
      Check 'BitLocker suspended: Windows does not say 1' (Wait-For 30 { (Protection) -ne '1' }) (Protection)
      Write-Host "note  the value while suspended: $(Protection)"
    } finally { "select vdisk file=`"$vhd`"`ndetach vdisk" | Set-Content "$work\vhd2.txt"; $gone = diskpart /s "$work\vhd2.txt" | Out-String; if ($LASTEXITCODE -ne 0) { Write-Host "note  the test disk stays attached (exit $LASTEXITCODE): $($gone.Trim())" } }
  } else { Write-Host 'skip  BitLocker values (this Windows has no BitLocker commands)' }

  # Reported lost: the next agent the task starts is refused, exits 0 and doesn't run on.
  $device = (Get-Content "$state\state.json" -Raw | ConvertFrom-Json).deviceId
  $lost = Invoke-RestMethod -Method Post -Uri "$($cp.control)/lost" -Body (@{ deviceId = $device } | ConvertTo-Json)
  Check 'an administrator reports the device lost' ($lost.status -eq 200) ($lost | ConvertTo-Json -Compress)
  Agents | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
  $last = $second.Substring($second.Length - 8)
  Check 'the agent the task starts next is refused' (Wait-For 330 { @(Get-Content "$work\requests.log" | Where-Object { $_ -eq "/api/device-agent/checkin 401 $last" }).Count -ge 1 }) (Get-Content "$work\requests.log" -Raw)
  Check 'and stops' (Wait-For 30 { @(Agents).Count -eq 0 })
} finally {
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  Stop-Process -Id $api.Id -Force -ErrorAction SilentlyContinue
}
if ($script:failures) { Write-Host "$script:failures check(s) failed"; exit 1 }
Write-Host 'All checks passed'
# Said here, or the caller takes the result of the last program that ran (the clean-up above).
exit 0
