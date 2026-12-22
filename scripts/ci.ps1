<#
.SYNOPSIS
Local / GitHub Actions verification pipeline for NetOps.

.DESCRIPTION
Steps: compile check -> ruff lint -> mypy type check -> JSON asset validation ->
tests + coverage (line + branch) -> CLI --help smoke -> doctor smoke -> SBOM.
Services/network/installers are not required for unit CI.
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

    # [1/8] Compile every Python module and the GUI entry script.
    Write-Host '[1/8] compile check: netops + netops_gui_entry.py + netops_cli_entry.py'
    $code = Invoke-Py -Arguments @('-m', 'compileall', '-q', 'netops', 'netops_gui_entry.py', 'netops_cli_entry.py')
    if ($code -ne 0) { Stop-Ci -Message "compile check failed (exit $code)" -Code 1 }
    Write-Host '  compile OK'

    # [2/8] Static lint gate (ruff config lives in pyproject.toml).
    Write-Host '[2/8] ruff lint: python -m ruff check .'
    $code = Invoke-Py -Arguments @('-m', 'ruff', 'check', '.')
    if ($code -ne 0) { Stop-Ci -Message "ruff lint failed (exit $code)" -Code 1 }
    Write-Host '  ruff OK'

    # [3/8] Type-check gate (stable module subset configured in pyproject.toml [tool.mypy]).
    Write-Host '[3/8] mypy type check: python -m mypy'
    $code = Invoke-Py -Arguments @('-m', 'mypy')
    if ($code -ne 0) { Stop-Ci -Message "mypy type check failed (exit $code)" -Code 1 }
    Write-Host '  mypy OK'

    # [4/8] Validate shipped JSON assets (action table, schemas, examples).
    Write-Host '[4/8] JSON assets parse'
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

    # [5/8] Tests + coverage (line + branch; or skip for a quick smoke).
    if ($SkipCoverage) {
        Write-Host '[5/8] tests + coverage skipped (-SkipCoverage)'
    } else {
        Write-Host "[5/8] tests + coverage (line + branch, fail-under $CoverageFailUnder%)"
        & (Join-Path $PSScriptRoot 'coverage.ps1') -FailUnder $CoverageFailUnder
        $code = $LASTEXITCODE
        if ($code -ne 0) { Stop-Ci -Message "coverage/test step failed (exit $code)" -Code $code }
        Write-Host '  coverage OK'
    }

    # [6/8] CLI help smoke.
    Write-Host '[6/8] CLI smoke: python -m netops --help'
    $code = Invoke-Py -Arguments @('-m', 'netops', '--help') -Quiet
    if ($code -ne 0) { Stop-Ci -Message "netops --help failed (exit $code)" -Code 1 }
    Write-Host '  CLI help OK'

    # [7/8] Doctor smoke -> artifacts/doctor.json.
    Write-Host '[7/8] doctor smoke: python -m netops doctor --out artifacts/doctor.json'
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

    # [8/8] CycloneDX SBOM for the installed Python environment -> artifacts/sbom.cdx.json.
    Write-Host '[8/8] SBOM: python scripts/make_sbom.py --out artifacts/sbom.cdx.json'
    $sbomJson = Join-Path $artifactDir 'sbom.cdx.json'
    if (Test-Path -LiteralPath $sbomJson) { Remove-Item -LiteralPath $sbomJson -Force }
    $code = Invoke-Py -Arguments @('scripts/make_sbom.py', '--out', 'artifacts/sbom.cdx.json')
    if ($code -ne 0) { Stop-Ci -Message "SBOM generation failed (exit $code)" -Code 1 }
    if (-not (Test-Path -LiteralPath $sbomJson)) { Stop-Ci -Message 'SBOM did not write artifacts/sbom.cdx.json' -Code 1 }
    $sbomCheck = @'
import json
import sys

with open("artifacts/sbom.cdx.json", "r", encoding="utf-8") as fh:
    data = json.load(fh)
if data.get("bomFormat") != "CycloneDX" or str(data.get("specVersion")) != "1.5":
    print("unexpected SBOM format/spec: %r %r" % (data.get("bomFormat"), data.get("specVersion")))
    sys.exit(1)
components = data.get("components") or []
if not components:
    print("SBOM has no components")
    sys.exit(1)
print("sbom.cdx.json OK: spec=%s components=%d" % (data.get("specVersion"), len(components)))
'@
    $sbomCheck | & $script:PythonExe -
    $code = $LASTEXITCODE
    if ($code -ne 0) { Stop-Ci -Message "sbom.cdx.json validation failed (exit $code)" -Code 1 }

    Write-Host ''
    Write-Host '== CI summary =='
    Write-Host '  [OK] compile check (netops + GUI/CLI entry scripts)'
    Write-Host '  [OK] ruff lint (E9/F, config in pyproject.toml)'
    Write-Host '  [OK] mypy type check (netops/config.py, netops/device/names.py, netops/trend.py)'
    Write-Host '  [OK] JSON assets parse'
    if ($SkipCoverage) {
        Write-Host '  [SKIP] tests + coverage (-SkipCoverage)'
    } else {
        Write-Host "  [OK] tests + coverage (line + branch, fail-under $CoverageFailUnder%)"
    }
    Write-Host '  [OK] CLI --help smoke'
    Write-Host '  [OK] doctor smoke -> artifacts/doctor.json'
    Write-Host '  [OK] SBOM -> artifacts/sbom.cdx.json'
    Write-Host 'CI PASSED'
    exit 0
}
finally {
    Pop-Location
}
