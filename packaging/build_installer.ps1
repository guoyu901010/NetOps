#requires -Version 5.1
<#
.SYNOPSIS
    Build the NetOps Windows installer (dist\NetOps-Setup.exe) with Inno Setup 6.
.DESCRIPTION
    Run build_dist.ps1 first so that dist\NetOps\NetOps.exe (the packaged app) exists.
    ISCC.exe is located from -Iscc, the standard Inno Setup 6 install locations,
    or PATH. The script fails when the app payload or the output is missing and
    prints the installer path, size and SHA-256.
.PARAMETER Iscc
    Optional explicit path to ISCC.exe (Inno Setup 6 command-line compiler).
.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_installer.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_installer.ps1
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_installer.ps1 -Iscc "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
#>
param(
    [string]$Iscc = '',
    [string]$AppVersion = ''
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$scriptDir = $PSScriptRoot
$iss = Join-Path $scriptDir 'NetOps.iss'
$appDir = Join-Path $root 'dist\NetOps'
$appExe = Join-Path $appDir 'NetOps.exe'
$setupExe = Join-Path $root 'dist\NetOps-Setup.exe'
$logDir = Join-Path $root 'build\installer'
$logPath = Join-Path $logDir 'iscc.log'

function Find-Iscc {
    param([string]$ExplicitPath)

    if ($ExplicitPath) {
        if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
            return (Resolve-Path -LiteralPath $ExplicitPath).Path
        }
        throw "ISCC.exe not found at -Iscc path: $ExplicitPath"
    }

    $candidates = @()
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe') }
    $candidates += 'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
    $candidates += 'C:\Program Files\Inno Setup 6\ISCC.exe'
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }

    foreach ($name in @('ISCC.exe', 'ISCC')) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd -and $cmd.Source) { return $cmd.Source }
    }

    throw 'ISCC.exe (Inno Setup 6) was not found. Install Inno Setup 6 (https://jrsoftware.org/isdl.php) or pass -Iscc <path to ISCC.exe>.'
}

if (-not (Test-Path -LiteralPath $iss -PathType Leaf)) {
    throw "Installer script not found: $iss"
}
if (-not (Test-Path -LiteralPath $appExe -PathType Leaf)) {
    throw 'dist\NetOps\NetOps.exe not found - run build_dist.ps1 first to build the app payload.'
}

$isccPath = Find-Iscc -ExplicitPath $Iscc
$innoDir = Split-Path -Parent $isccPath
$chineseIsl = Join-Path $innoDir 'Languages\ChineseSimplified.isl'
if (Test-Path -LiteralPath $chineseIsl -PathType Leaf) {
    $langLabel = 'ChineseSimplified (ChineseSimplified.isl)'
} else {
    $langLabel = 'English fallback (ChineseSimplified.isl not installed)'
}

Write-Host '[1/3] Preparing installer build ...'
Write-Host ('      ISCC        : ' + $isccPath)
Write-Host ('      Script      : ' + $iss)
Write-Host ('      App payload : ' + $appDir)
Write-Host ('      UI language : ' + $langLabel)

# Never report a stale installer if ISCC fails.
if (Test-Path -LiteralPath $setupExe -PathType Leaf) {
    Remove-Item -LiteralPath $setupExe -Force
}

Write-Host '[2/3] Compiling with Inno Setup ...'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

Push-Location -LiteralPath $scriptDir
$compileLines = @()
$compileExit = 1
try {
    # Windows PowerShell 5.1 turns redirected native stderr into ErrorRecords;
    # keep this one invocation non-terminating and decide by the exit code.
    $previousEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $isccArgs = @($iss)
        if ($AppVersion) {
            if ($AppVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid -AppVersion: $AppVersion (expected x.y.z)" }
            $isccArgs += ('/DAppVersion=' + $AppVersion)
        }
        $compileLines = @(& $isccPath @isccArgs 2>&1 | ForEach-Object { $_.ToString() })
        $compileExit = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousEap
    }
} finally {
    Pop-Location
}

$compileLines | Set-Content -LiteralPath $logPath -Encoding UTF8
# Print a condensed view; the full log (including per-file Compressing lines) stays in $logPath.
$compilePreview = @($compileLines | Where-Object { $_ -notmatch '^\s*Compressing:' -and $_ -notmatch '^Parsing \[Setup\] section' })
$compilePreview | ForEach-Object { Write-Host ('      ' + $_) }
Write-Host ('      Compile log : ' + $logPath + ' (' + $compileLines.Count + ' lines)')
if ($compileExit -ne 0) {
    throw ('ISCC failed with exit code ' + $compileExit + ' (see ' + $logPath + ')')
}
$warningLines = @($compileLines | Where-Object { $_ -match '(?i)\bwarning\b' })
if ($warningLines.Count -gt 0) {
    Write-Host ('      Warnings    : ' + $warningLines.Count + ' (review compile log)')
} else {
    Write-Host '      Warnings    : none'
}

Write-Host '[3/3] Verifying output ...'
if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) {
    throw ('Installer was not produced: ' + $setupExe)
}
$item = Get-Item -LiteralPath $setupExe
if ($item.Length -le 0) { throw ('Installer is empty: ' + $setupExe) }
$stream = [System.IO.File]::OpenRead($setupExe)
try {
    $mz0 = $stream.ReadByte()
    $mz1 = $stream.ReadByte()
} finally {
    $stream.Dispose()
}
if ($mz0 -ne 0x4D -or $mz1 -ne 0x5A) {
    throw ('Output is not a Windows PE executable (missing MZ header): ' + $setupExe)
}
$sha256 = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToLowerInvariant()

Write-Host ('      Installer   : ' + $item.FullName)
Write-Host ('      Size        : ' + $item.Length + ' bytes (' + ([Math]::Round($item.Length / 1MB, 2)) + ' MB)')
Write-Host ('      SHA256      : ' + $sha256)
Write-Host ('      Timestamp   : ' + $item.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'))
Write-Host ('Done: ' + $setupExe)
exit 0
