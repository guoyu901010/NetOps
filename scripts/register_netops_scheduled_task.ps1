#requires -Version 5.1
<#
.SYNOPSIS
    Register the current-user Windows Scheduled Task for the headless NetOps check.

.DESCRIPTION
    Registers a Windows Scheduled Task named "NetOps-ScheduledCheck" that runs
    scripts\netops_scheduled_check.ps1 with Windows PowerShell 5.1
    (powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass
    -WindowStyle Hidden -File ...). No GUI/Tk is launched.

    The task is registered for the current user with an interactive logon token
    (it runs while that user is logged on; a locked screen is fine, a signed-out
    or sleeping machine is not). The interval trigger repeats every
    -EveryMinutes minutes; -AtLogOn adds a second trigger at user logon.
    No task is started during registration unless -RunNow is explicitly given.
    -DryRun prints the full planned task action/trigger/settings and changes
    nothing (it does not call Register-ScheduledTask or Start-ScheduledTask).
    Re-running without -DryRun replaces an existing task with the same name.

    Do not run this script in test suites; tests only use -DryRun.

.PARAMETER EveryMinutes
    Repetition interval in minutes. Default 60, minimum 5.

.PARAMETER AtLogOn
    Also run at logon of the current user (adds a trigger; the interval trigger
    is kept).

.PARAMETER RunNow
    Start the task immediately after successful registration. Explicit only:
    registration never starts the task otherwise. With -DryRun it is only
    reported, never started.

.PARAMETER DryRun
    Print the planned program, arguments, triggers and settings without
    registering, changing, or starting anything.

.PARAMETER TaskName
    Scheduled task name (default NetOps-ScheduledCheck).

.PARAMETER CheckScript
    Path to netops_scheduled_check.ps1 (default: next to this script).

.PARAMETER ConfigPath
    Passed through to the check script as -ConfigPath (optional).

.PARAMETER OutDir
    Passed through to the check script as -OutDir (optional; default is
    netops\logs\scheduled under the CLI workspace).

.PARAMETER ExtraArgs
    Passed through to the check script as -ExtraArgs (appended to "run" only).
    Example: -ExtraArgs '--device-config "C:\NetOps\device_running_config.txt"'

.PARAMETER CliPath
    Passed through to the check script as -CliPath (optional).

.PARAMETER InventoryPath
    Passed through to the check script as -InventoryPath (optional).

.PARAMETER TrendDays
    Passed through to the check script when > 0 (default 0 = script default 7).

.PARAMETER Workers
    Passed through to the check script when > 0 (optional online-batch workers).

.PARAMETER BatchTimeout
    Passed through to the check script when > 0 (optional per-device seconds).

.PARAMETER SkipOnlineBatch
    Passed through to the check script (never run online-batch).

.PARAMETER TimeLimitMinutes
    Task Scheduler execution time limit in minutes (default 30). A hung run is
    terminated by Task Scheduler; the check script recovers stale locks.

.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -DryRun

.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -EveryMinutes 60 -AtLogOn

.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\register_netops_scheduled_task.ps1 -EveryMinutes 30 -RunNow -ExtraArgs '--device-config "C:\NetOps\device_running_config.txt"'

.NOTES
    Windows PowerShell 5.1 is used as the task host because its -File argument
    quoting for embedded quotes (\" inside double-quoted values) was verified;
    the scripts themselves are ASCII-only and also parse/run under PowerShell 7.
#>
[CmdletBinding()]
param(
    [int]$EveryMinutes = 60,
    [switch]$AtLogOn,
    [switch]$RunNow,
    [switch]$DryRun,
    [string]$TaskName = 'NetOps-ScheduledCheck',
    [string]$CheckScript = '',
    [string]$ConfigPath = '',
    [string]$OutDir = '',
    [string]$ExtraArgs = '',
    [string]$CliPath = '',
    [string]$InventoryPath = '',
    [int]$TrendDays = 0,
    [int]$Workers = 0,
    [double]$BatchTimeout = 0,
    [switch]$SkipOnlineBatch,
    [int]$TimeLimitMinutes = 30
)

$ErrorActionPreference = 'Stop'

function Resolve-FullPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

# Build one Windows command-line argument (always double-quoted) so that
# powershell.exe -File binds embedded spaces/quotes correctly. Windows
# PowerShell 5.1 resolves \" inside a double-quoted value to a literal quote;
# backslash runs before a quote or the closing quote are doubled.
function ConvertTo-ActionArgument {
    param([string]$Value)
    $sb = New-Object System.Text.StringBuilder
    $dq = [char]34
    $bs = [char]92
    [void]$sb.Append($dq)
    $slashes = 0
    for ($i = 0; $i -lt $Value.Length; $i++) {
        $ch = $Value[$i]
        if ($ch -eq $bs) { $slashes++; continue }
        if ($ch -eq $dq) {
            if ($slashes -gt 0) { [void]$sb.Append(('\' * ($slashes * 2 + 1))) } else { [void]$sb.Append('\') }
            [void]$sb.Append($dq)
            $slashes = 0
            continue
        }
        if ($slashes -gt 0) { [void]$sb.Append(('\' * $slashes)); $slashes = 0 }
        [void]$sb.Append($ch)
    }
    if ($slashes -gt 0) { [void]$sb.Append(('\' * ($slashes * 2))) }
    [void]$sb.Append($dq)
    return $sb.ToString()
}

try {
    if ([string]::IsNullOrWhiteSpace($TaskName)) { throw '-TaskName must not be empty.' }
    if ($TaskName -match '[\\/:*?"<>|]') { throw ('-TaskName contains characters that are not valid in a task name: ' + $TaskName) }
    if ($EveryMinutes -lt 5) { throw ('-EveryMinutes must be >= 5 (got ' + $EveryMinutes + '); the minimum interval is 5 minutes.') }
    if ($TimeLimitMinutes -lt 1) { throw ('-TimeLimitMinutes must be >= 1 (got ' + $TimeLimitMinutes + ')') }
    if ($TrendDays -ne 0 -and ($TrendDays -lt 1 -or $TrendDays -gt 365)) { throw ('-TrendDays must be 0 (use the check script default) or 1..365 (got ' + $TrendDays + ')') }
    if ($Workers -lt 0) { throw ('-Workers must be >= 0 (got ' + $Workers + ')') }
    if ($BatchTimeout -lt 0) { throw ('-BatchTimeout must be >= 0 (got ' + $BatchTimeout + ')') }

    if ([string]::IsNullOrWhiteSpace($CheckScript)) {
        $checkPath = Join-Path $PSScriptRoot 'netops_scheduled_check.ps1'
    } else {
        $checkPath = Resolve-FullPath $CheckScript
    }
    if (-not (Test-Path -LiteralPath $checkPath -PathType Leaf)) { throw ('check script not found: ' + $checkPath + ' (pass -CheckScript <path> or keep it next to this script)') }
    $checkPath = [System.IO.Path]::GetFullPath($checkPath)

    # The Task Scheduler action intentionally uses Windows PowerShell 5.1.
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $psExe -PathType Leaf)) {
        $cmd = Get-Command powershell.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $cmd -or -not $cmd.Source) { throw 'Windows PowerShell (powershell.exe) was not found; cannot build the scheduled task action.' }
        $psExe = [string]$cmd.Source
    }
    $psExe = [System.IO.Path]::GetFullPath($psExe)

    $configFull = ''
    if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
        $configFull = [System.IO.Path]::GetFullPath((Resolve-FullPath $ConfigPath))
        if (-not (Test-Path -LiteralPath $configFull -PathType Leaf)) { throw ('-ConfigPath not found: ' + $configFull) }
    }
    $outFull = ''
    if (-not [string]::IsNullOrWhiteSpace($OutDir)) { $outFull = [System.IO.Path]::GetFullPath((Resolve-FullPath $OutDir)) }
    $cliFull = ''
    if (-not [string]::IsNullOrWhiteSpace($CliPath)) {
        $cliFull = [System.IO.Path]::GetFullPath((Resolve-FullPath $CliPath))
        if (-not (Test-Path -LiteralPath $cliFull -PathType Leaf)) { throw ('-CliPath not found: ' + $cliFull) }
    }
    $invFull = ''
    if (-not [string]::IsNullOrWhiteSpace($InventoryPath)) { $invFull = [System.IO.Path]::GetFullPath((Resolve-FullPath $InventoryPath)) }

    $userId = $env:USERNAME
    try { $userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { }
    $description = 'NetOps headless scheduled inspection: run --once (endpoint) + optional online-batch + trend. Registered by scripts/register_netops_scheduled_task.ps1; no GUI, read-only.'

    $argParts = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', (ConvertTo-ActionArgument $checkPath))
    if ($configFull) { $argParts += @('-ConfigPath', (ConvertTo-ActionArgument $configFull)) }
    if ($outFull) { $argParts += @('-OutDir', (ConvertTo-ActionArgument $outFull)) }
    if ($ExtraArgs) { $argParts += @('-ExtraArgs', (ConvertTo-ActionArgument $ExtraArgs)) }
    if ($cliFull) { $argParts += @('-CliPath', (ConvertTo-ActionArgument $cliFull)) }
    if ($invFull) { $argParts += @('-InventoryPath', (ConvertTo-ActionArgument $invFull)) }
    if ($TrendDays -gt 0) { $argParts += @('-TrendDays', [string]$TrendDays) }
    if ($Workers -gt 0) { $argParts += @('-Workers', [string]$Workers) }
    if ($BatchTimeout -gt 0) { $argParts += @('-BatchTimeout', $BatchTimeout.ToString([System.Globalization.CultureInfo]::InvariantCulture)) }
    if ($SkipOnlineBatch) { $argParts += '-SkipOnlineBatch' }
    $actionArgs = $argParts -join ' '
    $actionWorkingDir = Split-Path -Parent $checkPath

    $startAt = (Get-Date).AddMinutes(1)
    $startAt = $startAt.AddSeconds(-1 * $startAt.Second).AddMilliseconds(-1 * $startAt.Millisecond)
    $startText = $startAt.ToString('yyyy-MM-dd HH:mm:ss')

    $triggerText = 'every ' + $EveryMinutes + ' minute(s), first run at ' + $startText + ' (no end date)'
    if ($AtLogOn) { $triggerText += '; plus at logon of ' + $userId }
    $triggerKinds = 'repetition'
    if ($AtLogOn) { $triggerKinds = 'repetition + logon' }
    $settingsText = 'StartWhenAvailable=True; AllowStartIfOnBatteries=True; DontStopIfGoingOnBatteries=True; MultipleInstances=IgnoreNew; ExecutionTimeLimit=PT' + $TimeLimitMinutes + 'M'
} catch {
    [Console]::Error.WriteLine('register_netops_scheduled_task: ERROR: ' + $_.Exception.Message)
    exit 2
}

$runNowPlan = 'no (pass -RunNow to start the task immediately after registration)'
if ($RunNow) { $runNowPlan = 'yes - would start task "' + $TaskName + '" immediately after registration (not started in dry run)' }

$planLines = @(
    'NetOps scheduled task plan',
    ('Task name      : ' + $TaskName),
    ('Description    : ' + $description),
    ('Program        : ' + $psExe),
    ('Arguments      : ' + $actionArgs),
    ('Working dir    : ' + $actionWorkingDir),
    ('Run as         : ' + $userId + ' (interactive logon, current user, limited privileges)'),
    ('Triggers       : ' + $triggerText),
    ('Settings       : ' + $settingsText),
    ('Run now        : ' + $runNowPlan),
    ('Registration   : Register-ScheduledTask -TaskName "' + $TaskName + '" -Action <Program + Arguments> -Trigger <' + $triggerKinds + '> -Settings <above> -Principal <current user, interactive, limited> -Force'),
    ('Command line   : ' + $psExe + ' ' + $actionArgs),
    'Logs / latest  : <OutDir>\latest.json and run-*.log (default: netops\logs\scheduled under the CLI workspace; the check script -DryRun prints the exact path)'
)

if ($DryRun) {
    Write-Output ('DRY RUN - nothing will be registered, changed, or started.')
    Write-Output ($planLines -join [Environment]::NewLine)
    Write-Output ('Dry run only - no task was created, modified, or started. Re-run without -DryRun to register "' + $TaskName + '".')
    exit 0
}

Write-Output ('Registering scheduled task "' + $TaskName + '" for ' + $userId + ' ...')
Write-Output ('  Program   : ' + $psExe)
Write-Output ('  Arguments : ' + $actionArgs)
Write-Output ('  Triggers  : ' + $triggerText)
Write-Output ('  Settings  : ' + $settingsText)

$existed = $false
try {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { $existed = $true }
} catch { $existed = $false }

try {
    $action = New-ScheduledTaskAction -Execute $psExe -Argument $actionArgs -WorkingDirectory $actionWorkingDir
    $triggerList = @(New-ScheduledTaskTrigger -Once -At $startAt -RepetitionInterval (New-TimeSpan -Minutes $EveryMinutes))
    if ($AtLogOn) { $triggerList += (New-ScheduledTaskTrigger -AtLogOn -User $userId) }
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeLimitMinutes)
    $principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggerList -Settings $settings -Principal $principal -Description $description -Force -ErrorAction Stop | Out-Null
} catch {
    [Console]::Error.WriteLine('register_netops_scheduled_task: ERROR: failed to register task "' + $TaskName + '": ' + $_.Exception.Message)
    exit 1
}

if ($existed) { Write-Output ('Registered task "' + $TaskName + '" (replaced the existing task with the same name).') }
else { Write-Output ('Registered task "' + $TaskName + '".') }
Write-Output 'Task Scheduler runs this task only while this user is logged on (interactive token). Locked screen is fine; logoff/sleep/hibernate are not.'
Write-Output ('Query : schtasks /Query /TN "' + $TaskName + '" /V /FO LIST')
Write-Output ('Run   : Start-ScheduledTask -TaskName "' + $TaskName + '"')
$unreg = Join-Path $PSScriptRoot 'unregister_netops_scheduled_task.ps1'
if (Test-Path -LiteralPath $unreg -PathType Leaf) {
    Write-Output ('Remove: ' + $psExe + ' -NoProfile -ExecutionPolicy Bypass -File "' + $unreg + '" -TaskName "' + $TaskName + '"')
}
if ($RunNow) {
    try {
        Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        Write-Output ('RunNow: started task "' + $TaskName + '". See the scheduled logs (latest.json / run-*.log).')
    } catch {
        [Console]::Error.WriteLine('register_netops_scheduled_task: task was registered, but RunNow failed: ' + $_.Exception.Message)
        exit 1
    }
} else {
    Write-Output ('RunNow: not started (explicit -RunNow only). The first scheduled run is at ' + $startText + '.')
}
exit 0
