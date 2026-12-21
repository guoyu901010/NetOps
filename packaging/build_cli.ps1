#requires -Version 5.1
<#
.SYNOPSIS
    Build the console NetOpsCLI.exe with PyInstaller and merge it into the onedir distribution.
.DESCRIPTION
    Creates a console (not windowed) PyInstaller onedir build in build\cli_dist\NetOpsCLI
    (NetOpsCLI.exe + _internal\) and then merges it into an existing dist\NetOps folder:
    NetOpsCLI.exe is copied next to NetOps.exe and the staging _internal\* tree is merged
    recursively into the target _internal\ (existing GUI-only files are kept).

    Run build_dist.ps1 first (it produces dist\NetOps\NetOps.exe). Call this script
    BEFORE zip compression and BEFORE the Inno Setup build so NetOpsCLI.exe ends up in
    both the portable zip and the installer.

    NetOpsCLI.exe accepts the same arguments as `python -m netops`, e.g.:
        NetOpsCLI.exe --help
        NetOpsCLI.exe doctor --out doctor.json
        NetOpsCLI.exe trend --days 7 --out trend.json
        NetOpsCLI.exe analyze-pcap capture.pcapng --out evidence.json
        NetOpsCLI.exe online-batch --inventory netops\inventory.json --out batch.json
.PARAMETER TargetDist
    Existing onedir distribution folder to merge into. Default: <root>\dist\NetOps.
.PARAMETER StageOnly
    Build / validate the staging output only; do not touch TargetDist.
.PARAMETER SkipBuild
    Reuse the existing staging build instead of invoking PyInstaller.
.PARAMETER StagingDir
    Staging onedir folder (contains NetOpsCLI.exe + _internal). Default: <OutDir>\NetOpsCLI.
.PARAMETER OutDir
    PyInstaller --distpath (parent of the staging folder). Default: <root>\build\cli_dist.
.PARAMETER Python
    Python interpreter to use. Default: $env:NETOPS_PY, then `python` from PATH,
    then the standard per-user / machine-wide Python 3.13 install paths.
.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_cli.ps1
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_cli.ps1 -StageOnly
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\packaging\build_cli.ps1 -SkipBuild -TargetDist D:\tmp\NetOps
#>
param(
    [string]$TargetDist = '',
    [switch]$StageOnly,
    [switch]$SkipBuild,
    [string]$StagingDir = '',
    [string]$OutDir = '',
    [string]$Python = ''
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$entry = Join-Path $root 'netops_cli_entry.py'
$icon = Join-Path $root 'packaging\netops.ico'
$initFile = Join-Path $root 'netops\__init__.py'
$workDir = Join-Path $root 'build\pyinstaller_cli'
$specDir = Join-Path $root 'build'
$versionFile = Join-Path $root 'build\cli_version_info.txt'
$buildLog = Join-Path $workDir 'build.log'

function Resolve-FullPath {
    param([string]$Path)
    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }
    return [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $Path))
}

function Get-DirSize {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return [long]0 }
    $items = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)
    if ($items.Count -eq 0) { return [long]0 }
    $sum = ($items | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $sum) { return [long]0 }
    return [long]$sum
}

function Get-FileCount {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return 0 }
    return @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue).Count
}

function Format-Bytes {
    param([long]$Bytes)
    return ('{0:N0} bytes ({1:N2} MB)' -f $Bytes, ($Bytes / 1MB))
}

function Find-Python {
    param([string]$Explicit)
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit -PathType Leaf) { return (Resolve-Path -LiteralPath $Explicit).Path }
        $cmd = Get-Command $Explicit -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd -and $cmd.Source) { return $cmd.Source }
        throw ('Python interpreter not found: ' + $Explicit)
    }
    if ($env:NETOPS_PY) {
        if (Test-Path -LiteralPath $env:NETOPS_PY -PathType Leaf) { return (Resolve-Path -LiteralPath $env:NETOPS_PY).Path }
        $cmd = Get-Command $env:NETOPS_PY -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd -and $cmd.Source) { return $cmd.Source }
        throw ('NETOPS_PY points to a missing interpreter: ' + $env:NETOPS_PY)
    }
    $cmd = Get-Command 'python' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return $cmd.Source }
    # Portable fallbacks (never a hardcoded developer profile path).
    if ($env:LOCALAPPDATA) {
        $perUser = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python313\python.exe'
        if (Test-Path -LiteralPath $perUser -PathType Leaf) { return $perUser }
    }
    if ($env:ProgramFiles) {
        $machine = Join-Path $env:ProgramFiles 'Python313\python.exe'
        if (Test-Path -LiteralPath $machine -PathType Leaf) { return $machine }
    }
    throw 'No Python interpreter found. Set NETOPS_PY or pass -Python <path>.'
}

function New-CliVersionInfo {
    param([string]$Path)
    $version = '0.2.0'
    if (Test-Path -LiteralPath $initFile -PathType Leaf) {
        $match = Select-String -LiteralPath $initFile -Pattern '__version__\s*=\s*["''"'']([^"''"'']+)["''"'']' | Select-Object -First 1
        if ($match -and $match.Matches.Count -gt 0) { $version = $match.Matches[0].Groups[1].Value }
    }
    $nums = @()
    foreach ($piece in ($version -split '\.')) {
        $digits = ($piece -replace '[^0-9]', '')
        if ($digits) { $nums += [int]$digits } else { $nums += 0 }
    }
    while ($nums.Count -lt 4) { $nums += 0 }
    $fileVersion = ($nums[0..3] -join ', ')
    $text = @(
        'VSVersionInfo(',
        ('  ffi=FixedFileInfo(filevers=({0}), prodvers=({0}), mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),' -f $fileVersion),
        '  kids=[',
        '    StringFileInfo([',
        "      StringTable('040904B0', [",
        "        StringStruct('CompanyName', 'NetOps'),",
        "        StringStruct('FileDescription', 'NetOps CLI'),",
        ("        StringStruct('FileVersion', '{0}.0')," -f $version),
        "        StringStruct('InternalName', 'NetOpsCLI'),",
        "        StringStruct('LegalCopyright', 'NetOps'),",
        "        StringStruct('OriginalFilename', 'NetOpsCLI.exe'),",
        "        StringStruct('ProductName', 'NetOps CLI'),",
        ("        StringStruct('ProductVersion', '{0}')" -f $version),
        '      ])',
        '    ]),',
        "    VarFileInfo([VarStruct('Translation', [1033, 1200])])",
        '  ]',
        ')'
    ) -join "`r`n"
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($Path, $text + "`r`n", $utf8Bom)
}

# ---- paths -----------------------------------------------------------------
if (-not $TargetDist) { $TargetDist = Join-Path $root 'dist\NetOps' }
$TargetDist = Resolve-FullPath $TargetDist

if ($StagingDir) {
    $StagingDir = Resolve-FullPath $StagingDir
    if ($OutDir) { $OutDir = Resolve-FullPath $OutDir } else { $OutDir = Split-Path -Parent $StagingDir }
} else {
    if ($OutDir) { $OutDir = Resolve-FullPath $OutDir } else { $OutDir = Resolve-FullPath (Join-Path $root 'build\cli_dist') }
    $StagingDir = Join-Path $OutDir 'NetOpsCLI'
}
$builtDir = Join-Path $OutDir 'NetOpsCLI'
$workDir = Resolve-FullPath $workDir
$specDir = Resolve-FullPath $specDir

if ([string]::Equals($StagingDir.TrimEnd('\'), $TargetDist.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
    throw '-StagingDir must not be the same folder as -TargetDist.'
}
if ($StagingDir.TrimEnd('\') -match '^[A-Za-z]:$') {
    throw ('Refusing to use a drive root as StagingDir: ' + $StagingDir)
}

# ---- [1/3] build or reuse staging ------------------------------------------
if ($SkipBuild) {
    Write-Host '[1/3] Reusing existing staging build (-SkipBuild) ...'
    if (-not (Test-Path -LiteralPath (Join-Path $StagingDir 'NetOpsCLI.exe') -PathType Leaf)) {
        throw ('-SkipBuild was given but no staging build exists: ' + (Join-Path $StagingDir 'NetOpsCLI.exe'))
    }
} else {
    Write-Host '[1/3] Building console NetOpsCLI.exe with PyInstaller ...'
    $py = Find-Python -Explicit $Python
    foreach ($required in @($entry, $icon)) {
        if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw ('Required build input missing: ' + $required) }
    }
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    New-Item -ItemType Directory -Force -Path $specDir | Out-Null
    New-CliVersionInfo -Path $versionFile

    $dataSources = @(
        (Join-Path $root 'netops\scripts'),
        (Join-Path $root 'netops\action_codes.json'),
        (Join-Path $root 'netops\action_codes.example.json'),
        (Join-Path $root 'netops\config.example.json'),
        (Join-Path $root 'netops\inventory.example.json'),
        (Join-Path $root 'netops\schema')
    )
    foreach ($src in $dataSources) {
        if (-not (Test-Path -LiteralPath $src)) { throw ('Required --add-data source missing: ' + $src) }
    }
    $pyArgs = @(
        '-m', 'PyInstaller',
        '--noconfirm', '--clean',
        '--console',
        '--name', 'NetOpsCLI',
        '--onedir',
        '--distpath', $OutDir,
        '--workpath', $workDir,
        '--specpath', $specDir,
        '--collect-all', 'scapy',
        '--add-data', "$root\netops\scripts;netops\scripts",
        '--add-data', "$root\netops\action_codes.json;netops",
        '--add-data', "$root\netops\action_codes.example.json;netops",
        '--add-data', "$root\netops\config.example.json;netops",
        '--add-data', "$root\netops\inventory.example.json;netops",
        '--add-data', "$root\netops\schema;netops\schema",
        '--add-data', "$root\packaging\netops.ico;netops",
        '--icon', $icon,
        '--version-file', $versionFile,
        $entry
    )

    Write-Host ('      Python      : ' + $py)
    Write-Host ('      Entry       : ' + $entry)
    Write-Host ('      OutDir      : ' + $OutDir)
    Write-Host ('      WorkDir     : ' + $workDir)

    $buildExit = 1
    $buildLines = @()
    Push-Location -LiteralPath $root
    try {
        $previousEap = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $buildLines = @(& $py @pyArgs 2>&1 | ForEach-Object { $_.ToString() })
            $buildExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousEap
        }
    } finally {
        Pop-Location
    }
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null
    $buildLines | Set-Content -LiteralPath $buildLog -Encoding UTF8
    $buildLines | Select-Object -Last 8 | ForEach-Object { Write-Host ('      ' + $_) }
    Write-Host ('      Build log   : ' + $buildLog)
    if ($buildExit -ne 0) { throw ('PyInstaller failed with exit code ' + $buildExit + ' (see ' + $buildLog + ')') }

    if (-not [string]::Equals($builtDir, $StagingDir, [System.StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath (Join-Path $StagingDir 'NetOps.exe')) {
            throw ('Refusing to replace StagingDir that contains NetOps.exe: ' + $StagingDir)
        }
        if (Test-Path -LiteralPath $StagingDir) { Remove-Item -LiteralPath $StagingDir -Recurse -Force }
        $parent = Split-Path -Parent $StagingDir
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        Move-Item -LiteralPath $builtDir -Destination $StagingDir
    }
}

# ---- [2/3] validate staging ------------------------------------------------
Write-Host '[2/3] Checking staging ...'
$stageExe = Join-Path $StagingDir 'NetOpsCLI.exe'
$stageInternal = Join-Path $StagingDir '_internal'
if (-not (Test-Path -LiteralPath $stageExe -PathType Leaf)) { throw ('Staging exe missing: ' + $stageExe) }
if (-not (Test-Path -LiteralPath $stageInternal -PathType Container)) { throw ('Staging _internal folder missing: ' + $stageInternal) }
foreach ($rel in @('netops\action_codes.json', 'netops\scripts\collect_endpoint.ps1', 'netops\schema\decision.v1.json')) {
    $full = Join-Path $stageInternal $rel
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw ('Staging is missing bundled data file: ' + $full) }
}
$stageExeSize = [long](Get-Item -LiteralPath $stageExe).Length
$stageInternalSize = Get-DirSize $stageInternal
$stageInternalCount = Get-FileCount $stageInternal

Write-Host ('      Staging dir  : ' + $StagingDir)
Write-Host ('      NetOpsCLI.exe: ' + (Format-Bytes $stageExeSize))
Write-Host ('      _internal    : ' + (Format-Bytes $stageInternalSize) + ', ' + $stageInternalCount + ' files')

if ($StageOnly) {
    Write-Host 'StageOnly: skipping merge into the target distribution.'
    Write-Host ('Done (staging): ' + $StagingDir)
    exit 0
}

# ---- [3/3] merge into target distribution ----------------------------------
Write-Host '[3/3] Merging into target distribution ...'
if (-not (Test-Path -LiteralPath $TargetDist -PathType Container)) {
    throw ('Target distribution not found: ' + $TargetDist + ' (run build_dist.ps1 first, or use -StageOnly)')
}
$targetInternal = Join-Path $TargetDist '_internal'
$targetExe = Join-Path $TargetDist 'NetOps.exe'
$hadGuiExe = Test-Path -LiteralPath $targetExe -PathType Leaf
if (-not $hadGuiExe) {
    Write-Warning ('Target has no NetOps.exe; is ' + $TargetDist + ' really a built NetOps distribution?')
}
$beforeTotal = Get-DirSize $TargetDist
$beforeCount = Get-FileCount $TargetDist
$beforeInternal = Get-DirSize $targetInternal

New-Item -ItemType Directory -Force -Path $targetInternal | Out-Null
$added = 0
$overwritten = 0
$stageFiles = @(Get-ChildItem -LiteralPath $stageInternal -Recurse -File -Force)
foreach ($file in $stageFiles) {
    $relative = $file.FullName.Substring($stageInternal.Length).TrimStart('\')
    $dest = Join-Path $targetInternal $relative
    if (Test-Path -LiteralPath $dest -PathType Leaf) { $overwritten++ } else { $added++ }
}
# Recursive merge: staging _internal\* overwrites same-name files in the target
# _internal\ and leaves target-only GUI files (tk/tcl/_tkinter.pyd, gui data) alone.
foreach ($child in @(Get-ChildItem -LiteralPath $stageInternal -Force)) {
    Copy-Item -LiteralPath $child.FullName -Destination $targetInternal -Recurse -Force
}
$targetCliExe = Join-Path $TargetDist 'NetOpsCLI.exe'
Copy-Item -LiteralPath $stageExe -Destination $targetCliExe -Force

if (-not (Test-Path -LiteralPath $targetCliExe -PathType Leaf)) { throw ('Merged NetOpsCLI.exe not found: ' + $targetCliExe) }
$mergedItem = Get-Item -LiteralPath $targetCliExe
if ($mergedItem.Length -ne $stageExeSize) { throw ('Merged NetOpsCLI.exe size mismatch: ' + $mergedItem.Length + ' != ' + $stageExeSize) }
$afterTotal = Get-DirSize $TargetDist
$afterCount = Get-FileCount $TargetDist
$afterInternal = Get-DirSize $targetInternal
$deltaTotal = $afterTotal - $beforeTotal
$deltaInternal = $afterInternal - $beforeInternal
$guiExeAfter = Test-Path -LiteralPath $targetExe -PathType Leaf
if ($hadGuiExe -and -not $guiExeAfter) { throw ('NetOps.exe disappeared during merge: ' + $targetExe) }

Write-Host '[3/3] Merge summary ...'
Write-Host ('      Target dist      : ' + $TargetDist)
Write-Host ('      NetOpsCLI.exe    : ' + (Format-Bytes $mergedItem.Length) + '  (copied from staging)')
Write-Host ('      _internal        : ' + $stageInternalCount + ' staging files (' + $added + ' new, ' + $overwritten + ' overwritten)')
Write-Host ('      _internal size   : ' + (Format-Bytes $beforeInternal) + ' -> ' + (Format-Bytes $afterInternal) + '  (delta ' + (Format-Bytes $deltaInternal) + ')')
Write-Host ('      Target total     : ' + (Format-Bytes $beforeTotal) + ' -> ' + (Format-Bytes $afterTotal) + '  (delta ' + (Format-Bytes $deltaTotal) + ')')
Write-Host ('      Target files     : ' + $beforeCount + ' -> ' + $afterCount)
Write-Host ('      NetOps.exe intact: ' + $guiExeAfter)
Write-Host ('Done: ' + $targetCliExe)
exit 0
