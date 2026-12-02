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

$api = Start-Process node -ArgumentList '--import', 'tsx', 'tests/windows/control-plane.ts', "`"$work`"" -WorkingDirectory $repo -PassThru -NoNewWindow `
  -RedirectStandardOutput "$work\api.out" -RedirectStandardError "$work\api.err"
try {
  if (-not (Wait-For 120 { Test-Path "$work\ready.json" })) { throw "The control plane did not start: $(Get-Content "$work\api.err" -Raw)" }
  $cp = Get-Content "$work\ready.json" -Raw | ConvertFrom-Json

  # A standard user prepared the folders in advance: they own them and gave everyone explicit rights.
  net user dnbplant "Pl4nt-$([guid]::NewGuid().ToString('N').Substring(0, 8))" /add | Out-Null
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

  & $installer -AgentPath $exe -Url $cp.url -Code $cp.codes[0]
  Check-Private 'first install'
  $first = Token
  Check 'nothing planted is left in the state folder' (@(Get-ChildItem $root -Recurse -Force | Where-Object { $_.Name -notin 'agent', 'state.json' }).Count -eq 0) "$(Get-ChildItem $root -Recurse -Force -Name)"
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

  # A failed enrollment (the code was used already) changes nothing.
  $refused = $false
  try { & $installer -AgentPath $exe -Url $cp.url -Code $cp.codes[0] } catch { $refused = "$_" -match 'Enrollment failed' }
  Check 'a used code is refused' $refused
  Check 'a failed enrollment leaves the installed agent running' ((Token) -eq $first -and @(Agents).Count -eq 1 -and @(Agents)[0].ProcessId -eq $running[0].ProcessId)
  Check 'a failed enrollment leaves nothing behind' (@(Get-ChildItem $root -Force).Count -eq 1) "$(Get-ChildItem $root -Force -Name)"

  # Installing again (a new enrollment) must replace the running agent, which holds the old credential in memory.
  & $installer -AgentPath $exe -Url $cp.url -Code $cp.codes[1]
  $second = Token
  Check 'installing again enrolls again' ($second -ne $first)
  Check 'the agent checks in with the new credential' (Wait-For 60 { (CheckIns $second) -ge 1 }) (Get-Content "$work\requests.log" -Raw)
  Check 'one agent process runs after installing again' (@(Agents).Count -eq 1) "$(@(Agents).Count) processes"
  Check-Private 'second install'

  # A crashed agent comes back with the 5-minute trigger.
  Agents | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
  Check 'the agent is stopped' (Wait-For 10 { @(Agents).Count -eq 0 })
  Check 'a stopped agent is started again within 5 minutes' (Wait-For 330 { @(Agents).Count -eq 1 })
} finally {
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
  Stop-Process -Id $api.Id -Force -ErrorAction SilentlyContinue
}
if ($script:failures) { Write-Host "$script:failures check(s) failed"; exit 1 }
Write-Host 'All checks passed'
