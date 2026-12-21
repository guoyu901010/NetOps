<#
.SYNOPSIS
Local / GitHub Actions verification pipeline for NetOps.

.DESCRIPTION
Steps: compile check -> JSON asset validation -> tests + coverage -> CLI --help smoke
-> doctor smoke. Services/network/installers are not required for unit CI.
Compatible with Windows PowerShell 5.1 and PowerShell 7+. Exits non-zero on first failure.
#>
[CmdletBinding()]
param(
    [int]$CoverageFailUnder = 75,
    [switch]$SkipCoverage
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Resolve-NetOpsPython {
    if ($env:NETOPS_PY) {
        return $env:NETOPS_PY
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) {
        if ($cmd.Source) { return [string]$cmd.Source }
        return 'python'
    }
    $fallback = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python313\python.exe'
    if (Test-Path -LiteralPath $fallback) {
        return $fallback
    }
    throw 'Python not found. Put Python 3.13 on PATH or set NETOPS_PY to python.exe.'
}

function Invoke-Py {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [switch]$Quiet
    )
    if ($Quiet) {
        & $script:PythonExe @Arguments | Out-Null
    } else {
        & $script:PythonExe @Arguments | Out-Host
    }
    $code = $LASTEXITCODE
    if ($null -eq $code) { $code = 0 }
    return [int]$code
}

function Stop-Ci {
    param([string]$Message, [int]$Code = 1)
    Write-Host "ERROR: $Message"
    Write-Host 'CI FAILED'
    exit $Code
}

$script:PythonExe = Resolve-NetOpsPython
Push-Location -LiteralPath $root
try {
    Write-Host '== NetOps CI =='
    Write-Host "Python: $script:PythonExe"
    & $script:PythonExe --version | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to start Python: $script:PythonExe"
    }

    $artifactDir = Join-Path $root 'artifacts'
    if (-not (Test-Path -LiteralPath $artifactDir)) {
        New-Item -ItemType Directory -Path $artifactDir -Force | Out-Null
    }

    # [1/5] Compile every Python module and the GUI entry script.
    Write-Host '[1/5] compile check: netops + netops_gui_entry.py + netops_cli_entry.py'
    $code = Invoke-Py -Arguments @('-m', 'compileall', '-q', 'netops', 'netops_gui_entry.py', 'netops_cli_entry.py')
    if ($code -ne 0) { Stop-Ci -Message "compile check failed (exit $code)" -Code 1 }
    Write-Host '  compile OK'

    # [2/5] Validate shipped JSON assets (action table, schemas, examples).
    Write-Host '[2/5] JSON assets parse'
    $jsonCheck = @'
import glob
import json
import sys

files = sorted(set(glob.glob("netops/*.json") + glob.glob("netops/schema/*.json")))
if not files:
    print("no JSON assets found")
    sys.exit(1)
bad = []
for path in files:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            json.load(fh)
    except Exception as exc:
        bad.append("%s: %s" % (path, exc))
if bad:
    for item in bad:
        print("INVALID JSON: " + item)
    sys.exit(1)
print("JSON parse OK: %d files" % len(files))
'@
    $jsonCheck | & $script:PythonExe -
    $code = $LASTEXITCODE
    if ($code -ne 0) { Stop-Ci -Message "JSON asset validation failed (exit $code)" -Code 1 }

    # [3/5] Tests + coverage (or skip for a quick smoke).
    if ($SkipCoverage) {
        Write-Host '[3/5] tests + coverage skipped (-SkipCoverage)'
    } else {
        Write-Host "[3/5] tests + coverage (fail-under $CoverageFailUnder%)"
        & (Join-Path $PSScriptRoot 'coverage.ps1') -FailUnder $CoverageFailUnder
        $code = $LASTEXITCODE
        if ($code -ne 0) { Stop-Ci -Message "coverage/test step failed (exit $code)" -Code $code }
        Write-Host '  coverage OK'
    }

    # [4/5] CLI help smoke.
    Write-Host '[4/5] CLI smoke: python -m netops --help'
    $code = Invoke-Py -Arguments @('-m', 'netops', '--help') -Quiet
    if ($code -ne 0) { Stop-Ci -Message "netops --help failed (exit $code)" -Code 1 }
    Write-Host '  CLI help OK'

    # [5/5] Doctor smoke -> artifacts/doctor.json.
    Write-Host '[5/5] doctor smoke: python -m netops doctor --out artifacts/doctor.json'
    $doctorJson = Join-Path $artifactDir 'doctor.json'
    if (Test-Path -LiteralPath $doctorJson) { Remove-Item -LiteralPath $doctorJson -Force }
    $code = Invoke-Py -Arguments @('-m', 'netops', 'doctor', '--out', 'artifacts/doctor.json') -Quiet
    if ($code -ne 0) { Stop-Ci -Message "netops doctor failed (exit $code)" -Code 1 }
    if (-not (Test-Path -LiteralPath $doctorJson)) { Stop-Ci -Message 'doctor did not write artifacts/doctor.json' -Code 1 }
    $doctorCheck = @'
import json
import sys

with open("artifacts/doctor.json", "r", encoding="utf-8") as fh:
    data = json.load(fh)
if data.get("schema") != "netops.delivery.v1":
    print("unexpected doctor schema: %r" % (data.get("schema"),))
    sys.exit(1)
checks = data.get("checks") or []
print("doctor.json OK: schema=%s checks=%d npcap_installed=%s" % (
    data.get("schema"), len(checks), bool((data.get("npcap") or {}).get("installed"))))
'@
    $doctorCheck | & $script:PythonExe -
    $code = $LASTEXITCODE
    if ($code -ne 0) { Stop-Ci -Message "doctor.json validation failed (exit $code)" -Code 1 }

    Write-Host ''
    Write-Host '== CI summary =='
    Write-Host '  [OK] compile check (netops + GUI/CLI entry scripts)'
    Write-Host '  [OK] JSON assets parse'
    if ($SkipCoverage) {
        Write-Host '  [SKIP] tests + coverage (-SkipCoverage)'
    } else {
        Write-Host "  [OK] tests + coverage (fail-under $CoverageFailUnder%)"
    }
    Write-Host '  [OK] CLI --help smoke'
    Write-Host '  [OK] doctor smoke -> artifacts/doctor.json'
    Write-Host 'CI PASSED'
    exit 0
}
finally {
    Pop-Location
}
