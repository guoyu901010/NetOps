#requires -Version 5.1
<#
.SYNOPSIS
    Unattended NetOps scheduled inspection (headless; no GUI / Tk).

.DESCRIPTION
    Runs the existing headless NetOps CLI on a timer (Windows Task Scheduler):
      1. run --once --trigger scheduled --skip-device
         Endpoint evidence -> decision -> incident + audit record (feeds trend).
      2. online-batch --inventory <file> --out <file>
         Only when the inventory file exists and -SkipOnlineBatch is not given.
         Read-only SSH/SNMP collection of every configured device.
      3. trend --days <N> --out <file>
         Rolling inspection trend summary built from the incident history.

    Writes a per-run log, a per-run JSON, optional full step outputs and an
    atomically refreshed latest.json under <cli workspace>\netops\logs\scheduled
    (override with -OutDir). A lock file prevents overlapping runs.

    CLI discovery order:
      -CliPath  >  <script dir>\NetOpsCLI.exe  >  <workspace>\NetOpsCLI.exe
      >  <workspace>\dist\NetOps\NetOpsCLI.exe  >  %LOCALAPPDATA%\Programs\NetOps\NetOpsCLI.exe
      >  python -m netops (source checkout, or a .py entry via -CliPath).
    The script never opens a GUI, never writes credentials and only runs the
    read-only CLI subcommands listed above.

.PARAMETER ConfigPath
    Optional path to a netops config.json. Passed to the CLI as --config.
    Relative paths are resolved against the current PowerShell location; the
    scheduled task always passes absolute paths.

.PARAMETER OutDir
    Directory for scheduled-check logs / latest.json. Default:
    <cli workspace>\netops\logs\scheduled (for NetOpsCLI.exe the workspace is
    the exe directory; for source mode it is the repository root).

.PARAMETER ExtraArgs
    Extra CLI arguments appended to the core "run" command only. Example:
    -ExtraArgs '--device-config "C:\NetOps\device_running_config.txt"'
    Relative paths inside ExtraArgs resolve against the CLI working directory;
    prefer absolute paths. ExtraArgs cannot change the subcommand.

.PARAMETER CliPath
    Explicit path to NetOpsCLI.exe (or a Python entry script for source mode).

.PARAMETER InventoryPath
    Override the device inventory path (default: cfg paths.inventory, else
    <cli workspace>\netops\inventory.json).

.PARAMETER TrendDays
    Days for the trend summary (default 7, 1..365).

.PARAMETER Workers
    Optional online-batch worker count (<= 0 omits the flag: CLI default 4).

.PARAMETER BatchTimeout
    Optional online-batch per-device timeout in seconds (<= 0 omits the flag).

.PARAMETER KeepRuns
    Keep this many newest run-* artifacts under OutDir (0 = keep all; default 30).

.PARAMETER LockStaleMinutes
    A lock older than this (or owned by a dead PID) is treated as stale and
    recovered (default 180).

.PARAMETER SkipOnlineBatch
    Never run online-batch, even when an inventory file exists.

.PARAMETER DryRun
    Print the resolved plan and planned CLI commands; do not execute or write
    anything (no directory, log, lock or latest.json is created).

.NOTES
    Exit codes:
      0 = healthy: core check normal and no errors.
      1 = attention: check completed, but the diagnosis is not normal, endpoint
          evidence had errors, online-batch reported failed/unhealthy devices,
          or a non-core step (online-batch / trend) failed.
      2 = error: the core check could not run (bad parameters/config, CLI not
          found, "run" failed, no incident was produced, unexpected error).
      3 = skipped: another scheduled check holds the lock; latest.json is left
          untouched.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = '',
    [string]$OutDir = '',
    [string]$ExtraArgs = '',
    [string]$CliPath = '',
    [string]$InventoryPath = '',
    [int]$TrendDays = 7,
    [int]$Workers = 0,
    [double]$BatchTimeout = 0,
    [int]$KeepRuns = 30,
    [int]$LockStaleMinutes = 180,
    [switch]$SkipOnlineBatch,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$startedAt = Get-Date
# Diagnosis label the decision engine uses for a healthy endpoint check (U+6B63 U+5E38).
# Keep this script ASCII-only so Windows PowerShell 5.1 parses it regardless of code page.
$normalDiagnosis = (([char]0x6B63).ToString() + ([char]0x5E38).ToString())
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList $false
# Make child CLI output UTF-8 too (PyInstaller exe / python) and decode captured
# stdout as UTF-8 when the host allows it; JSON is always read/written as UTF-8.
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
try { [Console]::OutputEncoding = $script:Utf8NoBom } catch { }
$script:RunLog = ''
$script:ConfigPathAbs = ''

function Write-CheckLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'CLI')][string]$Level = 'INFO'
    )
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:RunLog) {
        try { Add-Content -LiteralPath $script:RunLog -Value $line -Encoding UTF8 } catch { }
    }
    Write-Host $line
}

function Resolve-FullPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Get-PythonLauncher {
    if (-not [string]::IsNullOrWhiteSpace($env:NETOPS_PYTHON)) {
        if (Test-Path -LiteralPath $env:NETOPS_PYTHON -PathType Leaf) {
            return [pscustomobject]@{ Exe = $env:NETOPS_PYTHON; BaseArgs = @() }
        }
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd -and $cmd.Source) {
        return [pscustomobject]@{ Exe = [string]$cmd.Source; BaseArgs = @() }
    }
    $py = Get-Command py -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $py -and $py.Source) {
        return [pscustomobject]@{ Exe = [string]$py.Source; BaseArgs = @('-3') }
    }
    return $null
}

function Split-ArgumentString {
    param([string]$Text)
    $tokens = New-Object 'System.Collections.Generic.List[string]'
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $buffer = New-Object System.Text.StringBuilder
    $quote = [char]0
    $hasToken = $false
    $dq = [char]34
    $sq = [char]39
    $bs = [char]92
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $ch = $Text[$i]
        if ($quote -ne [char]0) {
            if ($ch -eq $quote) { $quote = [char]0 }
            elseif ($ch -eq $bs -and $quote -eq $dq -and ($i + 1) -lt $Text.Length -and ($Text[$i + 1] -eq $dq -or $Text[$i + 1] -eq $bs)) {
                $i++
                [void]$buffer.Append($Text[$i])
            } else { [void]$buffer.Append($ch) }
        } elseif ($ch -eq $dq -or $ch -eq $sq) {
            $quote = $ch
            $hasToken = $true
        } elseif ([char]::IsWhiteSpace($ch)) {
            if ($hasToken -or $buffer.Length -gt 0) {
                $tokens.Add($buffer.ToString())
                [void]$buffer.Clear()
                $hasToken = $false
            }
        } else {
            [void]$buffer.Append($ch)
            $hasToken = $true
        }
    }
    if ($quote -ne [char]0) { throw 'Unterminated quote in ExtraArgs.' }
    if ($hasToken -or $buffer.Length -gt 0) { $tokens.Add($buffer.ToString()) }
    return @($tokens.ToArray())
}

function Format-DisplayArg {
    param([string]$Value)
    if ($Value -eq '') { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = $Value.Replace('"', '\"')
    return '"' + $escaped + '"'
}

function Format-CommandLine {
    param([string]$File, [string[]]$Arguments)
    $parts = @((Format-DisplayArg $File))
    foreach ($a in @($Arguments)) { $parts += (Format-DisplayArg ([string]$a)) }
    return ($parts -join ' ')
}

function Read-JsonFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json) } catch { return $null }
}

function Write-JsonAtomic {
    param([string]$Path, $Object)
    $json = ($Object | ConvertTo-Json -Depth 12) + [Environment]::NewLine
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $tmp = $Path + '.' + $PID + '.tmp'
    [System.IO.File]::WriteAllText($tmp, $json, $script:Utf8NoBom)
    try { Move-Item -LiteralPath $tmp -Destination $Path -Force -ErrorAction Stop }
    catch {
        Copy-Item -LiteralPath $tmp -Destination $Path -Force
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}

function Get-IncidentNameSet {
    param([string]$Dir)
    $set = @{}
    if (Test-Path -LiteralPath $Dir -PathType Container) {
        foreach ($f in @(Get-ChildItem -LiteralPath $Dir -Filter '*.json' -File -ErrorAction SilentlyContinue)) {
            if ($f.Name -notlike '*.meta.json') { $set[$f.Name.ToLowerInvariant()] = $true }
        }
    }
    return $set
}

function Invoke-NetOpsCli {
    param([string[]]$Arguments, [string]$Label)
    $all = @($script:CliPrefix + @($Arguments))
    Write-CheckLog ('[' + $Label + '] command: ' + (Format-CommandLine $script:CliExe $all))
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $lines = @()
    $code = 1
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        Set-Variable -Name PSNativeCommandUseErrorActionPreference -Value $false -Scope Local -ErrorAction SilentlyContinue
        Push-Location -LiteralPath $script:CliWorkspace
        try {
            $lines = @(& $script:CliExe @all 2>&1 | ForEach-Object { [string]$_ })
            $code = $LASTEXITCODE
            if ($null -eq $code) { $code = 0 }
        } finally { Pop-Location }
    } catch {
        $lines += ('ERROR invoking CLI: ' + $_.Exception.Message)
        $code = 2
    } finally {
        $ErrorActionPreference = $previous
    }
    $watch.Stop()
    foreach ($l in $lines) { Write-CheckLog $l 'CLI' }
    return [pscustomobject]@{
        ExitCode = [int]$code
        DurationMs = [int]$watch.ElapsedMilliseconds
        Output = $lines
    }
}

function Enter-CheckLock {
    param([string]$Path, [int]$StaleMinutes)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $stream = $null
        try {
            $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
            $payload = '{{"pid":{0},"started":"{1}","host":"{2}"}}' -f $PID, (Get-Date).ToString('o'), $env:COMPUTERNAME
            $bytes = $script:Utf8NoBom.GetBytes($payload)
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
            $stream.Dispose()
            $stream = $null
            return $true
        } catch [System.IO.IOException] {
            if ($null -ne $stream) { try { $stream.Dispose() } catch { }; $stream = $null }
            if (-not [System.IO.File]::Exists($Path)) { continue }
            $stale = $false
            $holder = Read-JsonFile $Path
            if ($null -ne $holder -and $null -ne $holder.pid) {
                $holderPid = 0
                if ([int]::TryParse([string]$holder.pid, [ref]$holderPid)) {
                    if ($holderPid -le 0) { $stale = $true }
                    elseif ($null -eq (Get-Process -Id $holderPid -ErrorAction SilentlyContinue)) { $stale = $true }
                }
            }
            if (-not $stale) {
                try {
                    $age = (Get-Date) - (Get-Item -LiteralPath $Path).LastWriteTime
                    if ($age.TotalMinutes -ge $StaleMinutes) { $stale = $true }
                } catch { }
            }
            if ($stale) {
                try { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop; continue } catch { return $false }
            }
            return $false
        } catch {
            if ($null -ne $stream) { try { $stream.Dispose() } catch { } }
            throw
        }
    }
    return $false
}

function Exit-CheckLock {
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return }
    $holder = Read-JsonFile $Path
    if ($null -eq $holder -or [string]$holder.pid -eq [string]$PID) {
        try { Remove-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { }
    }
}

function Remove-OldRunArtifacts {
    param([string]$Dir, [int]$Keep)
    if ($Keep -le 0) { return }
    $runs = @(Get-ChildItem -LiteralPath $Dir -Filter 'run-*.json' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike '*.online-batch.json' -and $_.Name -notlike '*.trend.json' } |
        Sort-Object Name -Descending)
    if ($runs.Count -le $Keep) { return }
    for ($i = $Keep; $i -lt $runs.Count; $i++) {
        $stem = $runs[$i].FullName.Substring(0, $runs[$i].FullName.Length - 5)
        foreach ($suffix in @('.json', '.log', '.trend.json', '.online-batch.json')) {
            $candidate = $stem + $suffix
            if ([System.IO.File]::Exists($candidate)) {
                try { Remove-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue } catch { }
            }
        }
    }
}

# ---------------------------------------------------------------- resolve plan
try {
    $scriptDir = $PSScriptRoot
    $baseRoot = Split-Path -Parent $scriptDir
    if ((Test-Path -LiteralPath (Join-Path $scriptDir 'netops\__init__.py')) -or (Test-Path -LiteralPath (Join-Path $scriptDir 'NetOpsCLI.exe'))) { $baseRoot = $scriptDir }

    if ($TrendDays -lt 1 -or $TrendDays -gt 365) { throw ('-TrendDays must be between 1 and 365 (got ' + $TrendDays + ')') }
    if ($Workers -lt 0) { throw ('-Workers must be >= 0 (got ' + $Workers + ')') }
    if ($BatchTimeout -lt 0) { throw ('-BatchTimeout must be >= 0 (got ' + $BatchTimeout + ')') }
    if ($KeepRuns -lt 0) { throw ('-KeepRuns must be >= 0 (got ' + $KeepRuns + ')') }
    if ($LockStaleMinutes -lt 1) { throw ('-LockStaleMinutes must be >= 1 (got ' + $LockStaleMinutes + ')') }
    $extraTokens = @()
    try { $extraTokens = @(Split-ArgumentString $ExtraArgs) } catch { throw ('-ExtraArgs: ' + $_.Exception.Message) }

    # ---- discover the CLI -------------------------------------------------
    $cliKind = ''
    $cliExe = ''
    $cliPrefix = @()
    $cliWorkspace = ''
    if (-not [string]::IsNullOrWhiteSpace($CliPath)) {
        $cliCandidate = Resolve-FullPath $CliPath
        if (-not (Test-Path -LiteralPath $cliCandidate -PathType Leaf)) { throw ('-CliPath not found: ' + $cliCandidate) }
        if ([System.IO.Path]::GetExtension($cliCandidate).ToLowerInvariant() -eq '.py') {
            $python = Get-PythonLauncher
            if ($null -eq $python) { throw '-CliPath is a .py entry but no Python interpreter was found (set NETOPS_PYTHON or put python on PATH).' }
            $cliKind = 'python-script'
            $cliExe = $python.Exe
            $cliPrefix = @($python.BaseArgs + @($cliCandidate))
            $cliWorkspace = $baseRoot
            if (-not (Test-Path -LiteralPath (Join-Path $cliWorkspace 'netops\__init__.py'))) { $cliWorkspace = Split-Path -Parent $cliCandidate }
        } else {
            $cliKind = 'exe'
            $cliExe = $cliCandidate
            $cliPrefix = @()
            $cliWorkspace = Split-Path -Parent $cliCandidate
        }
    } else {
        $exeCandidates = @(
            (Join-Path $scriptDir 'NetOpsCLI.exe'),
            (Join-Path $baseRoot 'NetOpsCLI.exe'),
            (Join-Path $baseRoot 'dist\NetOps\NetOpsCLI.exe')
        )
        if ($env:LOCALAPPDATA) { $exeCandidates += (Join-Path $env:LOCALAPPDATA 'Programs\NetOps\NetOpsCLI.exe') }
        foreach ($cand in $exeCandidates) {
            if ($cand -and (Test-Path -LiteralPath $cand -PathType Leaf)) { $cliExe = $cand; break }
        }
        if ($cliExe) {
            $cliKind = 'exe'
            $cliPrefix = @()
            $cliWorkspace = Split-Path -Parent $cliExe
        } else {
            $python = Get-PythonLauncher
            if ($null -eq $python) { throw 'NetOpsCLI.exe not found and no Python interpreter is available. Build dist\NetOps\NetOpsCLI.exe, install NetOps, or put python on PATH.' }
            if (-not (Test-Path -LiteralPath (Join-Path $baseRoot 'netops\__init__.py'))) { throw ('NetOpsCLI.exe not found and the script is not inside a NetOps source checkout: ' + $baseRoot) }
            $cliKind = 'python-module'
            $cliExe = $python.Exe
            $cliPrefix = @($python.BaseArgs + @('-m', 'netops'))
            $cliWorkspace = $baseRoot
        }
    }
    $cliExe = [System.IO.Path]::GetFullPath($cliExe)
    $cliWorkspace = [System.IO.Path]::GetFullPath($cliWorkspace)

    # ---- output directory -------------------------------------------------
    if ([string]::IsNullOrWhiteSpace($OutDir)) {
        $outDirAbs = Join-Path $cliWorkspace 'netops\logs\scheduled'
    } else {
        $outDirAbs = Resolve-FullPath $OutDir
    }
    $outDirAbs = [System.IO.Path]::GetFullPath($outDirAbs)

    # ---- config (fail fast on a broken explicit config) -------------------
    $configAbs = ''
    $configObj = $null
    if (-not [string]::IsNullOrWhiteSpace($ConfigPath)) {
        $configAbs = [System.IO.Path]::GetFullPath((Resolve-FullPath $ConfigPath))
        if (-not (Test-Path -LiteralPath $configAbs -PathType Leaf)) { throw ('-ConfigPath not found: ' + $configAbs) }
        try { $configObj = Get-Content -LiteralPath $configAbs -Raw -Encoding UTF8 | ConvertFrom-Json }
        catch { throw ('-ConfigPath is not valid JSON: ' + $configAbs + ' : ' + $_.Exception.Message) }
    }
    $script:ConfigPathAbs = $configAbs

    # ---- paths the CLI will use (mirror netops/config.py resolve_path) ----
    $logsRel = 'netops\logs'
    $invRel = 'netops\inventory.json'
    if ($null -ne $configObj -and $null -ne $configObj.paths) {
        if ($configObj.paths.logs_dir) { $logsRel = [string]$configObj.paths.logs_dir }
        if ($configObj.paths.inventory) { $invRel = [string]$configObj.paths.inventory }
    }
    if ([System.IO.Path]::IsPathRooted($logsRel)) { $logsRoot = [System.IO.Path]::GetFullPath($logsRel) }
    else { $logsRoot = [System.IO.Path]::GetFullPath((Join-Path $cliWorkspace $logsRel)) }
    if (-not [string]::IsNullOrWhiteSpace($InventoryPath)) {
        $inventoryAbs = [System.IO.Path]::GetFullPath((Resolve-FullPath $InventoryPath))
    } elseif ([System.IO.Path]::IsPathRooted($invRel)) {
        $inventoryAbs = [System.IO.Path]::GetFullPath($invRel)
    } else {
        $inventoryAbs = [System.IO.Path]::GetFullPath((Join-Path $cliWorkspace $invRel))
    }
    $inventoryFound = Test-Path -LiteralPath $inventoryAbs -PathType Leaf
    $batchWillRun = (-not $SkipOnlineBatch) -and $inventoryFound
} catch {
    [Console]::Error.WriteLine('netops_scheduled_check: ERROR: ' + $_.Exception.Message)
    exit 2
}

$configShown = '(default)'
if ($configAbs) { $configShown = $configAbs }
$batchPreviewReason = 'inventory not found: ' + $inventoryAbs
if ($SkipOnlineBatch) { $batchPreviewReason = 'skipped by -SkipOnlineBatch' }
elseif ($inventoryFound) { $batchPreviewReason = 'enabled (inventory found)' }

# ---- command lines ---------------------------------------------------------
$runCliArgs = @()
if ($configAbs) { $runCliArgs += @('--config', $configAbs) }
$runCliArgs += @('run', '--once', '--trigger', 'scheduled', '--skip-device')
$runCliArgs += $extraTokens

$batchBaseArgs = @()
if ($configAbs) { $batchBaseArgs += @('--config', $configAbs) }
$batchBaseArgs += @('online-batch', '--inventory', $inventoryAbs)
if ($Workers -gt 0) { $batchBaseArgs += @('--workers', [string]$Workers) }
if ($BatchTimeout -gt 0) { $batchBaseArgs += @('--timeout', $BatchTimeout.ToString([System.Globalization.CultureInfo]::InvariantCulture)) }

$trendBaseArgs = @()
if ($configAbs) { $trendBaseArgs += @('--config', $configAbs) }
$trendBaseArgs += @('trend', '--days', [string]$TrendDays)

$previewId = Get-Date -Format 'yyyyMMdd-HHmmss'

if ($DryRun) {
    Write-Output 'NetOps scheduled check - DRY RUN (nothing will be executed or written)'
    Write-Output ('CLI           : [' + $cliKind + '] ' + (Format-CommandLine $cliExe $cliPrefix))
    Write-Output ('Workspace     : ' + $cliWorkspace)
    Write-Output ('Config        : ' + $configShown)
    Write-Output ('Logs dir      : ' + $logsRoot)
    Write-Output ('OutDir        : ' + $outDirAbs)
    Write-Output ('Lock file     : ' + (Join-Path $outDirAbs '.scheduled-check.lock'))
    Write-Output ('Inventory     : ' + $inventoryAbs + ' (exists: ' + $inventoryFound + ')')
    Write-Output ('Online batch  : ' + $batchPreviewReason)
    Write-Output ('Retention     : keep newest ' + $KeepRuns + ' run(s) (0 = all)')
    Write-Output ('Stale lock    : ' + $LockStaleMinutes + ' minute(s)')
    Write-Output 'Planned steps :'
    Write-Output ('  1. run   : ' + (Format-CommandLine $cliExe (@($cliPrefix) + $runCliArgs)))
    if ($batchWillRun) {
        $previewBatchArgs = @($batchBaseArgs + @('--out', (Join-Path $outDirAbs ('run-' + $previewId + '.online-batch.json'))))
        Write-Output ('  2. batch : ' + (Format-CommandLine $cliExe (@($cliPrefix) + $previewBatchArgs)))
    } else {
        Write-Output ('  2. batch : (skipped - ' + $batchPreviewReason + ')')
    }
    $previewTrendArgs = @($trendBaseArgs + @('--out', (Join-Path $outDirAbs ('run-' + $previewId + '.trend.json'))))
    Write-Output ('  3. trend : ' + (Format-CommandLine $cliExe (@($cliPrefix) + $previewTrendArgs)))
    Write-Output ('Run artifacts : ' + (Join-Path $outDirAbs 'latest.json') + ' , run-' + $previewId + '.json , run-' + $previewId + '.log')
    Write-Output 'Exit codes    : 0 healthy / 1 attention / 2 error / 3 skipped (lock held)'
    exit 0
}

# ---- execution -------------------------------------------------------------
if (-not (Test-Path -LiteralPath $outDirAbs -PathType Container)) { New-Item -ItemType Directory -Path $outDirAbs -Force | Out-Null }

$runId = Get-Date -Format 'yyyyMMdd-HHmmss'
if ([System.IO.File]::Exists((Join-Path $outDirAbs ('run-' + $runId + '.log'))) -or [System.IO.File]::Exists((Join-Path $outDirAbs ('run-' + $runId + '.json')))) {
    $runId = $runId + '-' + $PID
}
$runLog = Join-Path $outDirAbs ('run-' + $runId + '.log')
$runJson = Join-Path $outDirAbs ('run-' + $runId + '.json')
$latestPath = Join-Path $outDirAbs 'latest.json'
$lockPath = Join-Path $outDirAbs '.scheduled-check.lock'
$script:RunLog = $runLog
$script:CliExe = $cliExe
$script:CliPrefix = @($cliPrefix)
$script:CliWorkspace = $cliWorkspace

$userId = $env:USERNAME
try { $userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name } catch { }

Write-CheckLog 'NetOps scheduled check starting (headless CLI; no GUI).'
Write-CheckLog ('host=' + $env:COMPUTERNAME + ' user=' + $userId + ' pid=' + $PID + ' run_id=' + $runId)
Write-CheckLog ('cli=[' + $cliKind + '] ' + (Format-CommandLine $cliExe $cliPrefix))
Write-CheckLog ('workspace=' + $cliWorkspace)
Write-CheckLog ('config=' + $configShown)
Write-CheckLog ('logs_dir=' + $logsRoot)
Write-CheckLog ('out_dir=' + $outDirAbs)
Write-CheckLog ('inventory=' + $inventoryAbs + ' found=' + $inventoryFound + ' batch=' + $batchWillRun)

$stepList = @()
$errors = @()
$attention = $false
$coreOk = $false
$exitCode = 2
$lockAcquired = $false
$configValue = $null
if ($configAbs) { $configValue = $configAbs }

$result = [ordered]@{
    schema = 'netops.scheduled.v1'
    run_id = $runId
    started = $startedAt.ToString('yyyy-MM-ddTHH:mm:sszzz')
    finished = $null
    duration_ms = 0
    host = $env:COMPUTERNAME
    user = $userId
    cli = [ordered]@{ kind = $cliKind; path = $cliExe }
    config = $configValue
    out_dir = $outDirAbs
    log_file = $runLog
    lock_file = $lockPath
    inventory = $inventoryAbs
    inventory_found = $inventoryFound
    extra_args = @($extraTokens)
    status = 'error'
    exit_code = 2
    attention = $true
    errors = @()
    steps = @()
    decision = $null
    online_batch = $null
    trend = $null
}

try {
    $lockAcquired = Enter-CheckLock -Path $lockPath -StaleMinutes $LockStaleMinutes
    if (-not $lockAcquired) {
        $exitCode = 3
        Write-CheckLog ('Another scheduled check holds the lock (' + $lockPath + '); skipping this run (exit 3). latest.json is left untouched.') 'WARN'
    } else {
        Write-CheckLog ('lock acquired: ' + $lockPath)

        # ---------------- step 1: core endpoint run -------------------------
        $incidentsDir = Join-Path $logsRoot 'incidents'
        $beforeIncidents = Get-IncidentNameSet $incidentsDir
        $runRes = Invoke-NetOpsCli -Arguments $runCliArgs -Label 'run'
        $runStep = [ordered]@{
            name = 'run'
            status = 'error'
            exit_code = $runRes.ExitCode
            duration_ms = $runRes.DurationMs
            command = @($runCliArgs)
            error = $null
            summary = $null
        }
        $newIncidents = @()
        if (Test-Path -LiteralPath $incidentsDir -PathType Container) {
            $afterIncidents = Get-IncidentNameSet $incidentsDir
            $newIncidents = @(Get-ChildItem -LiteralPath $incidentsDir -Filter '*.json' -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -notlike '*.meta.json' -and -not ($beforeIncidents.ContainsKey($_.Name.ToLowerInvariant())) } |
                Sort-Object LastWriteTime -Descending)
        }
        $incident = $null
        $incidentPath = ''
        foreach ($f in $newIncidents) {
            $j = Read-JsonFile $f.FullName
            if ($null -ne $j -and ([string]$j.trigger -eq 'scheduled')) { $incident = $j; $incidentPath = $f.FullName; break }
        }
        if ($null -eq $incident -and $newIncidents.Count -gt 0) {
            $incident = Read-JsonFile $newIncidents[0].FullName
            $incidentPath = $newIncidents[0].FullName
        }
        if ($runRes.ExitCode -ne 0) {
            $runStep['error'] = 'run exited with code ' + $runRes.ExitCode
        } elseif ($null -eq $incident) {
            $runStep['error'] = 'run completed but no new incident was found under ' + $incidentsDir
        } else {
            $diag = [string]$incident.decision.diagnosis
            $evErrors = 0
            if ($null -ne $incident.evidence -and $null -ne $incident.evidence.endpoint) {
                $evList = @($incident.evidence.endpoint.errors)
                $evErrors += $evList.Count
            }
            if ($null -ne $incident.extra -and $incident.extra.device_error) { $evErrors += 1 }
            $runAbnormal = ($diag -ne $normalDiagnosis) -or ($evErrors -gt 0)
            $runStatus = 'ok'
            if ($runAbnormal) { $runStatus = 'abnormal' }
            $runStep['status'] = $runStatus
            $decisionSummary = [ordered]@{
                diagnosis = $diag
                confidence = [string]$incident.decision.confidence
                action = [string]$incident.decision.action
                requires_approval = [bool]$incident.decision.requires_approval
                trigger = [string]$incident.trigger
                incident_id = [string]$incident.id
                incident_file = $incidentPath
                evidence_errors = $evErrors
                ts = [string]$incident.ts
            }
            $runStep['summary'] = $decisionSummary
            $result['decision'] = $decisionSummary
            if ($runAbnormal) { $attention = $true }
        }
        if ($null -ne $runStep['error']) {
            $errors += [string]$runStep['error']
            $attention = $true
        }
        $stepList += $runStep
        $coreOk = ($runStep['status'] -ne 'error')
        if (-not $coreOk) {
            Write-CheckLog ('core run step failed: ' + $runStep['error']) 'ERROR'
        } else {
            Write-CheckLog ('run result: diagnosis=' + $result['decision']['diagnosis'] + ' confidence=' + $result['decision']['confidence'] + ' action=' + $result['decision']['action'] + ' incident=' + $result['decision']['incident_id'])
        }

        if ($coreOk) {
            # ---------------- step 2: online-batch (optional) --------------
            $batchStep = [ordered]@{
                name = 'online-batch'
                status = 'skipped'
                exit_code = $null
                duration_ms = 0
                command = @()
                error = $null
                summary = $null
            }
            $skipReason = ''
            if ($SkipOnlineBatch) { $skipReason = 'skipped by -SkipOnlineBatch' }
            elseif (-not $inventoryFound) { $skipReason = 'inventory not found: ' + $inventoryAbs }
            if ($skipReason) {
                $batchStep['summary'] = [ordered]@{ reason = $skipReason }
                Write-CheckLog ('online-batch: ' + $skipReason)
            } else {
                $batchOut = Join-Path $outDirAbs ('run-' + $runId + '.online-batch.json')
                $batchArgs = @($batchBaseArgs + @('--out', $batchOut))
                $batchScan = Invoke-NetOpsCli -Arguments $batchArgs -Label 'online-batch'
                $batchStep['exit_code'] = $batchScan.ExitCode
                $batchStep['duration_ms'] = $batchScan.DurationMs
                $batchStep['command'] = @($batchArgs)
                $batchJson = Read-JsonFile $batchOut
                if ($null -ne $batchJson -and $null -ne $batchJson.summary) {
                    $bs = $batchJson.summary
                    $batchSummary = [ordered]@{
                        total = [int]$bs.total
                        ok = [int]$bs.ok
                        failed = [int]$bs.failed
                        healthy = [int]$bs.healthy
                        faults = [int]$bs.faults
                        by_diagnosis = $bs.by_diagnosis
                        inventory = [string]$batchJson.inventory
                        file = $batchOut
                    }
                    $batchStep['summary'] = $batchSummary
                    $result['online_batch'] = $batchSummary
                    $batchAbnormal = ($batchSummary['failed'] -gt 0) -or ($batchSummary['faults'] -gt 0)
                    if ($batchScan.ExitCode -ne 0 -and -not $batchAbnormal) {
                        $batchStep['status'] = 'error'
                        $batchStep['error'] = 'online-batch exited with code ' + $batchScan.ExitCode + ' without reporting failed devices'
                    } elseif ($batchAbnormal) {
                        $batchStep['status'] = 'abnormal'
                        $attention = $true
                    } else {
                        $batchStep['status'] = 'ok'
                    }
                    Write-CheckLog ('online-batch result: total=' + $batchSummary['total'] + ' ok=' + $batchSummary['ok'] + ' failed=' + $batchSummary['failed'] + ' healthy=' + $batchSummary['healthy'] + ' faults=' + $batchSummary['faults'])
                } else {
                    $batchStep['status'] = 'error'
                    $batchStep['error'] = 'online-batch did not produce a parseable result (exit code ' + $batchScan.ExitCode + ')'
                }
                if ($null -ne $batchStep['error']) {
                    $errors += [string]$batchStep['error']
                    $attention = $true
                    Write-CheckLog ('online-batch step failed: ' + $batchStep['error']) 'ERROR'
                }
            }
            $stepList += $batchStep

            # ---------------- step 3: trend --------------------------------
            $trendOut = Join-Path $outDirAbs ('run-' + $runId + '.trend.json')
            $trendArgs = @($trendBaseArgs + @('--out', $trendOut))
            $trendRes = Invoke-NetOpsCli -Arguments $trendArgs -Label 'trend'
            $trendStep = [ordered]@{
                name = 'trend'
                status = 'error'
                exit_code = $trendRes.ExitCode
                duration_ms = $trendRes.DurationMs
                command = @($trendArgs)
                error = $null
                summary = $null
            }
            $trendJson = Read-JsonFile $trendOut
            if ($trendRes.ExitCode -eq 0 -and $null -ne $trendJson) {
                $trendSummary = [ordered]@{
                    days = [int]$trendJson.days
                    total = [int]$trendJson.total
                    normal = [int]$trendJson.normal
                    abnormal = [int]$trendJson.abnormal
                    abnormal_rate = $trendJson.abnormal_rate
                    delta_abnormal = $trendJson.delta_abnormal
                    generated = [string]$trendJson.generated
                    summary_text = [string]$trendJson.summary_text
                    file = $trendOut
                }
                $trendStep['status'] = 'ok'
                $trendStep['summary'] = $trendSummary
                $result['trend'] = $trendSummary
                Write-CheckLog ('trend: ' + $trendSummary['summary_text'])
            } else {
                $trendStep['error'] = 'trend failed or produced no JSON (exit code ' + $trendRes.ExitCode + ')'
                $errors += [string]$trendStep['error']
                $attention = $true
                Write-CheckLog ('trend step failed: ' + $trendStep['error']) 'ERROR'
            }
            $stepList += $trendStep

            if ($attention) { $exitCode = 1 } else { $exitCode = 0 }
        } else {
            $exitCode = 2
        }

        # ---------------- finalize + persist --------------------------------
        $finishedAt = Get-Date
        $result['finished'] = $finishedAt.ToString('yyyy-MM-ddTHH:mm:sszzz')
        $result['duration_ms'] = [int]($finishedAt - $startedAt).TotalMilliseconds
        $result['steps'] = @($stepList)
        $result['errors'] = @($errors)
        $result['attention'] = $attention
        $finalStatus = 'error'
        if ($exitCode -eq 0) { $finalStatus = 'ok' }
        elseif ($exitCode -eq 1) { $finalStatus = 'attention' }
        $result['status'] = $finalStatus
        $result['exit_code'] = $exitCode

        Write-JsonAtomic -Path $runJson -Object $result
        Write-JsonAtomic -Path $latestPath -Object $result
        try { Remove-OldRunArtifacts -Dir $outDirAbs -Keep $KeepRuns } catch { Write-CheckLog ('prune warning: ' + $_.Exception.Message) 'WARN' }

        Write-CheckLog ('==== RESULT status=' + $finalStatus + ' exit_code=' + $exitCode + ' duration_ms=' + $result['duration_ms'] + ' errors=' + $errors.Count + ' ====')
        Write-CheckLog ('artifacts: run_json=' + $runJson + ' latest=' + $latestPath)
        if ($errors.Count -gt 0) {
            foreach ($e in $errors) { Write-CheckLog ('error: ' + $e) 'ERROR' }
        }
    }
} catch {
    $fatal = $_.Exception.Message
    $exitCode = 2
    $attention = $true
    Write-CheckLog ('FATAL: ' + $fatal) 'ERROR'
    if ($_.ScriptStackTrace) { Write-CheckLog ('stack: ' + $_.ScriptStackTrace) 'ERROR' }
    if ($lockAcquired) {
        try {
            $errors += $fatal
            $finishedAt = Get-Date
            $result['finished'] = $finishedAt.ToString('yyyy-MM-ddTHH:mm:sszzz')
            $result['duration_ms'] = [int]($finishedAt - $startedAt).TotalMilliseconds
            $result['steps'] = @($stepList)
            $result['errors'] = @($errors)
            $result['attention'] = $true
            $result['status'] = 'error'
            $result['exit_code'] = 2
            Write-JsonAtomic -Path $runJson -Object $result
            Write-JsonAtomic -Path $latestPath -Object $result
            Write-CheckLog ('artifacts: run_json=' + $runJson + ' latest=' + $latestPath)
        } catch {
            Write-CheckLog ('failed to persist error result: ' + $_.Exception.Message) 'ERROR'
        }
    }
} finally {
    if ($lockAcquired) { Exit-CheckLock $lockPath }
}

if ($exitCode -eq 3) { exit 3 }
exit $exitCode
