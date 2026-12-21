#requires -Version 5.1
<#
.SYNOPSIS
    Unregister the Windows Scheduled Task created by register_netops_scheduled_task.ps1.

.DESCRIPTION
    Removes the current-user scheduled task "NetOps-ScheduledCheck" (or the name
    passed with -TaskName). Logs under netops\logs\scheduled and the NetOps
    install itself are NOT touched. Idempotent: if the task is not registered it
    prints a note and exits 0.
    -DryRun only reports what would be removed; nothing is changed.
    Uses Unregister-ScheduledTask when available, with a schtasks.exe fallback.

.PARAMETER TaskName
    Scheduled task name to remove (default NetOps-ScheduledCheck).

.PARAMETER DryRun
    Print whether the task exists and what would happen; do not remove anything.
#>
[CmdletBinding()]
param(
    [string]$TaskName = 'NetOps-ScheduledCheck',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($TaskName)) {
    [Console]::Error.WriteLine('unregister_netops_scheduled_task: ERROR: -TaskName must not be empty.')
    exit 2
}

function Invoke-SchTasks {
    param([string[]]$Arguments)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& schtasks.exe @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 1 }
    } catch {
        $output = @($_.Exception.Message)
        $code = 1
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{ ExitCode = [int]$code; Output = $output }
}

$haveCmdlet = $null -ne (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)
$exists = $false

if ($haveCmdlet) {
    try {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($null -ne $task) { $exists = $true }
    } catch {
        $haveCmdlet = $false
    }
}
if (-not $exists -and -not $haveCmdlet) {
    $probe = Invoke-SchTasks @('/Query', '/TN', $TaskName)
    if ($probe.ExitCode -eq 0) { $exists = $true }
}

if (-not $exists) {
    Write-Output ('Scheduled task "' + $TaskName + '" is not registered; nothing to remove.')
    exit 0
}

if ($DryRun) {
    Write-Output ('DRY RUN: would unregister scheduled task "' + $TaskName + '". Nothing was changed.')
    exit 0
}

try {
    if ($haveCmdlet) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
    } else {
        $deleted = Invoke-SchTasks @('/Delete', '/TN', $TaskName, '/F')
        if ($deleted.ExitCode -ne 0) { throw ('schtasks /Delete failed (exit ' + $deleted.ExitCode + '): ' + ($deleted.Output -join ' ')) }
    }
} catch {
    [Console]::Error.WriteLine('unregister_netops_scheduled_task: ERROR: failed to unregister "' + $TaskName + '": ' + $_.Exception.Message)
    exit 1
}

Write-Output ('Unregistered scheduled task "' + $TaskName + '". Scheduled logs and NetOps files were kept.')
exit 0
