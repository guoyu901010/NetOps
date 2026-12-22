param(
    [string]$SignPfx = '',
    [string]$SignPfxPassword = '',
    [string]$SignThumbprint = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$SkipInstaller,
    [switch]$NoSign,
    [switch]$IncludeDevSigning,
    [string]$Python = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# If no commercial PFX/thumbprint was supplied, use the local dev signing certificate
# (CN=NetOps Local Code Signing in CurrentUser\My) when present.  That cert is
# self-signed: signatures are structurally valid but only become 'Valid' after the
# certificate is explicitly trusted by the user (scripts\install-dev-cert.ps1).
# Pass -SignPfx/-SignThumbprint to override, or -NoSign to force unsigned output.
$devCertThumb = ''
$devCertNotAfter = ''
try {
    $devCert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq 'CN=NetOps Local Code Signing' -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($devCert) {
        $devCertThumb = $devCert.Thumbprint
        $devCertNotAfter = $devCert.NotAfter.ToString('yyyy-MM-dd')
    }
} catch { Write-Warning "Dev certificate detection skipped: $_" }
$usingDevCert = $false
if (-not $NoSign -and -not $SignPfx -and -not $SignThumbprint -and $devCertThumb) {
    $SignThumbprint = $devCertThumb
    $usingDevCert = $true
    Write-Host "[sign] Auto-detected local dev code-signing cert: CN=NetOps Local Code Signing (valid to $devCertNotAfter, thumb $devCertThumb)"
}
if ($usingDevCert -and $TimestampUrl) {
    Write-Host '[sign] Self-signed dev cert: skipping RFC 3161 timestamp server (no public trust chain).'
    $TimestampUrl = ''
}
# dev-signing/ (public cert + trust helpers) is shipped only when signing with the dev
# certificate (auto or explicit thumbprint) or when -IncludeDevSigning is passed.  With a
# commercial PFX / other thumbprint it stays out of the zip/installer.
$includeDevSigning = [bool]($usingDevCert -or $IncludeDevSigning -or ($devCertThumb -and $SignThumbprint -and ($SignThumbprint -eq $devCertThumb)))

function Invoke-Sign([string[]]$paths) {
    if (-not $SignPfx -and -not $SignThumbprint) { return }
    $sign = Join-Path $root 'packaging\sign_dist.ps1'
    if (-not (Test-Path $sign)) { throw 'packaging\sign_dist.ps1 not found' }
    Write-Host '[sign] Signing with supplied certificate ...'
    & $sign -Pfx $SignPfx -PfxPassword $SignPfxPassword -Thumbprint $SignThumbprint -TimestampUrl $TimestampUrl -Files $paths
    if ($LASTEXITCODE -ne 0) { throw 'code signing failed' }
}
# Python resolution (portable: works on a clean clone / hosted CI runner):
#   -Python <path|name> -> $env:NETOPS_PY -> python on PATH -> standard Python 3.13 install paths.
# Never hardcode a developer's profile directory here.
function Resolve-NetOpsPython {
    param([string]$Explicit = '')
    $configured = @()
    if ($Explicit) { $configured += $Explicit }
    if ($env:NETOPS_PY) { $configured += $env:NETOPS_PY }
    foreach ($candidate in $configured) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return (Resolve-Path -LiteralPath $candidate).Path }
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd -and $cmd.Source) { return [string]$cmd.Source }
        throw "Python interpreter not found: $candidate (from -Python or NETOPS_PY)"
    }
    $cmd = Get-Command 'python' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { return [string]$cmd.Source }
    if ($env:LOCALAPPDATA) {
        $perUser = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python313\python.exe'
        if (Test-Path -LiteralPath $perUser -PathType Leaf) { return $perUser }
    }
    if ($env:ProgramFiles) {
        $machine = Join-Path $env:ProgramFiles 'Python313\python.exe'
        if (Test-Path -LiteralPath $machine -PathType Leaf) { return $machine }
    }
    throw 'Python 3.13 not found. Put python on PATH, set NETOPS_PY, or pass -Python <path>.'
}
$py = Resolve-NetOpsPython -Explicit $Python
Write-Host "Python: $py"
Set-Location $root

# Single source of truth for the release version: netops/__init__.py::__version__.
$version = (& $py -c 'import netops; print(netops.__version__)').Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch '^\d+\.\d+\.\d+$') { throw "Could not read a x.y.z version from netops.__version__ (got '$version')" }
$version4 = "$version.0"
Write-Host "Release version: $version"

Write-Host '[1/5] Running tests ...'
& $py -m unittest discover -s netops\tests -t . 2>&1 | Select-Object -Last 3
if ($LASTEXITCODE -ne 0) { throw 'tests failed' }

Write-Host '[2/5] Building with PyInstaller ...'
$iconArgs = @(); if (Test-Path "$root\packaging\netops.ico") { $iconArgs = @('--icon', "$root\packaging\netops.ico", '--add-data', "$root\packaging\netops.ico;netops") }
$versionArgs = @()
$viTemplate = Join-Path $root 'packaging\version_info.txt'
if (Test-Path $viTemplate) {
    $tuple = "$($version.Split('.')[0]), $($version.Split('.')[1]), $($version.Split('.')[2]), 0"
    $viText = (Get-Content -LiteralPath $viTemplate -Raw -Encoding UTF8).Replace('@VERSION_TUPLE@', $tuple).Replace('@VERSION4@', $version4).Replace('@VERSION@', $version)
    New-Item -ItemType Directory -Force -Path "$root\build" | Out-Null
    $viPath = "$root\build\version_info.txt"
    Set-Content -LiteralPath $viPath -Value $viText -Encoding UTF8
    $versionArgs = @('--version-file', $viPath)
}
& $py -m PyInstaller --noconfirm --clean --windowed --name NetOps --onedir --distpath "$root\dist" --workpath "$root\build\pyinstaller" --collect-all scapy --add-data "$root\netops\scripts;netops\scripts" --add-data "$root\netops\action_codes.json;netops" --add-data "$root\netops\action_codes.example.json;netops" --add-data "$root\netops\config.example.json;netops" --add-data "$root\netops\schema;netops\schema" @iconArgs @versionArgs --hidden-import netops.gui.app "$root\netops_gui_entry.py" 2>&1 | Select-Object -Last 1
if ($LASTEXITCODE -ne 0) { throw 'pyinstaller failed' }

Write-Host '[3/5] Copying user-editable files ...'
New-Item -ItemType Directory -Force -Path "$root\dist\NetOps\netops" | Out-Null
Copy-Item "$root\netops\action_codes.json" "$root\dist\NetOps\netops\action_codes.json" -Force
Copy-Item "$root\netops\action_codes.example.json" "$root\dist\NetOps\netops\action_codes.example.json" -Force
Copy-Item "$root\netops\config.example.json" "$root\dist\NetOps\netops\config.example.json" -Force
Copy-Item "$root\netops\inventory.example.json" "$root\dist\NetOps\netops\inventory.example.json" -Force
if (Test-Path "$root\packaging\使用说明.txt") {
    Copy-Item "$root\packaging\使用说明.txt" "$root\dist\NetOps\使用说明.txt" -Force
}
# License & third-party notices, including scapy's GPL-2.0 text (redistribution obligation).
foreach ($doc in 'LICENSE', 'THIRD_PARTY_NOTICES.md') {
    if (Test-Path "$root\$doc") { Copy-Item "$root\$doc" "$root\dist\NetOps\$doc" -Force }
}
if (Test-Path "$root\packaging\licenses") {
    New-Item -ItemType Directory -Force -Path "$root\dist\NetOps\licenses" | Out-Null
    Copy-Item "$root\packaging\licenses\*" "$root\dist\NetOps\licenses\" -Force
}
# Dev signing public cert + explanation, for internal users who want to trust the dev signature.
if ($includeDevSigning -and (Test-Path "$root\packaging\dev-signing\NetOps-Local-CodeSigning.cer")) {
    New-Item -ItemType Directory -Force -Path "$root\dist\NetOps\dev-signing" | Out-Null
    Copy-Item "$root\packaging\dev-signing\NetOps-Local-CodeSigning.cer" "$root\dist\NetOps\dev-signing\" -Force
    if (Test-Path "$root\packaging\dev-signing\README.txt") {
        Copy-Item "$root\packaging\dev-signing\README.txt" "$root\dist\NetOps\dev-signing\README.txt" -Force
    }
    foreach ($helper in 'install-dev-cert.ps1', 'uninstall-dev-cert.ps1') {
        if (Test-Path "$root\scripts\$helper") { Copy-Item "$root\scripts\$helper" "$root\dist\NetOps\dev-signing\$helper" -Force }
    }
}
foreach ($f in 'selftest-report.json', 'selftest-trace.txt', 'argv-debug.txt') {
    Remove-Item (Join-Path "$root\dist\NetOps" $f) -ErrorAction SilentlyContinue
}
Get-ChildItem "$root\dist\NetOps" -Directory | Where-Object { $_.Name -like 'tmp*' } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

# Unattended scheduled-inspection scripts + guide.  Ship only these three scripts (not
# the whole scripts\ directory) plus SCHEDULING.md at the app root, so the portable
# zip and the installer can register a task without a source checkout.
$scheduledScripts = 'netops_scheduled_check.ps1', 'register_netops_scheduled_task.ps1', 'unregister_netops_scheduled_task.ps1'
$scheduledScriptsDir = "$root\dist\NetOps\scripts"
New-Item -ItemType Directory -Force -Path $scheduledScriptsDir | Out-Null
foreach ($name in $scheduledScripts) {
    $src = "$root\scripts\$name"
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination "$scheduledScriptsDir\$name" -Force
    } else {
        Write-Warning "Scheduled-check script not found - skipping: $src"
    }
}
if (Test-Path -LiteralPath "$root\packaging\SCHEDULING.md") {
    Copy-Item -LiteralPath "$root\packaging\SCHEDULING.md" -Destination "$root\dist\NetOps\SCHEDULING.md" -Force
} else {
    Write-Warning 'packaging\SCHEDULING.md not found - skipping'
}

Write-Host '[3b/5] Building + merging console CLI (NetOpsCLI.exe) ...'
$cliScript = Join-Path $root 'packaging\build_cli.ps1'
if (Test-Path $cliScript) {
    & $cliScript -TargetDist "$root\dist\NetOps"
    if ($LASTEXITCODE -ne 0) { throw 'CLI build/merge failed' }
} else {
    Write-Warning 'packaging\build_cli.ps1 not found - skipping console CLI build'
}

Invoke-Sign @("$root\dist\NetOps\NetOps.exe", "$root\dist\NetOps\NetOpsCLI.exe")

Write-Host '[4/5] Zipping ...'
$zip = "$root\dist\NetOps-v$version-win64.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path "$root\dist\NetOps" -DestinationPath $zip -CompressionLevel Optimal
Write-Host "Done: $zip"

$setup = "$root\dist\NetOps-Setup.exe"
if (-not $SkipInstaller) {
    $instScript = Join-Path $root 'packaging\build_installer.ps1'
    if (Test-Path $instScript) {
        Write-Host '[5/5] Building Windows installer ...'
        try {
            & $instScript -AppVersion $version
            if ($LASTEXITCODE -ne 0) { throw "build_installer exited $LASTEXITCODE" }
            Invoke-Sign @($setup)
        } catch {
            Write-Warning "Installer build skipped/failed: $_"
        }
    } else {
        Write-Host '[5/5] Installer script not present - skipping installer build'
    }
}

$sums = @()
foreach ($f in @($zip, $setup)) {
    if (Test-Path -LiteralPath $f) { $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower(); $sums += "$h  $(Split-Path -Leaf $f)" }
}
if ($sums.Count -gt 0) { $sums | Set-Content -Path "$root\dist\SHA256SUMS.txt" -Encoding UTF8 }
if (-not $SignPfx -and -not $SignThumbprint) { Write-Host '[sign] No certificate supplied - artifacts are unsigned (see packaging\sign_dist.ps1).' }
Write-Host 'Done.'
