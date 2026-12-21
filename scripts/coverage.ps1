<#
.SYNOPSIS
Run the NetOps unit tests under coverage and enforce the source-only threshold.

.DESCRIPTION
Works from any directory; always runs from the repository root.
Outputs: artifacts/coverage.xml (unless -NoXml) and artifacts/htmlcov/ (unless -NoHtml).
Python resolution: $env:NETOPS_PY when set, otherwise `python` from PATH
(CI: actions/setup-python), with a fallback to the default Python 3.13 install path.
Compatible with Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param(
    [int]$FailUnder = 75,
    [switch]$NoHtml,
    [switch]$NoXml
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
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & $script:PythonExe @Arguments | Out-Host
    $code = $LASTEXITCODE
    if ($null -eq $code) { $code = 0 }
    return [int]$code
}

$script:PythonExe = Resolve-NetOpsPython
Push-Location -LiteralPath $root
try {
    Write-Host '== NetOps coverage =='
    Write-Host "Python: $script:PythonExe"
    Write-Host "Root  : $root"
    & $script:PythonExe --version | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to start Python: $script:PythonExe"
    }

    $artifactDir = Join-Path $root 'artifacts'
    $xmlPath = Join-Path $artifactDir 'coverage.xml'
    $htmlDir = Join-Path $artifactDir 'htmlcov'
    if (-not (Test-Path -LiteralPath $artifactDir)) {
        New-Item -ItemType Directory -Path $artifactDir -Force | Out-Null
    }
    # Never leave stale coverage artifacts from an earlier run behind.
    if (Test-Path -LiteralPath $xmlPath) { Remove-Item -LiteralPath $xmlPath -Force }
    if (Test-Path -LiteralPath $htmlDir) { Remove-Item -LiteralPath $htmlDir -Recurse -Force }

    Write-Host '[1/5] coverage erase'
    $code = Invoke-Py -Arguments @('-m', 'coverage', 'erase')
    if ($code -ne 0) {
        Write-Host "ERROR: coverage erase failed (exit $code)"
        Write-Host 'COVERAGE FAILED'
        exit 1
    }

    # Hardware-dependent live-sniff tests are skipped under CI/coverage: with Npcap installed
    # scapy may leave NpcapHelper.exe inheriting stdout, hanging pipe consumers.  The plain
    # local `unittest discover` run still exercises them (0 skip).
    $oldSkipHw = $env:NETOPS_SKIP_LIVE_HW
    $env:NETOPS_SKIP_LIVE_HW = '1'
    Write-Host '[2/5] unit tests under coverage (hardware live sniff skipped via NETOPS_SKIP_LIVE_HW=1)'
    $testCode = Invoke-Py -Arguments @('-m', 'coverage', 'run', '-m', 'unittest', 'discover', '-s', 'netops/tests', '-t', '.')
    if ($null -eq $oldSkipHw) { Remove-Item Env:NETOPS_SKIP_LIVE_HW -ErrorAction SilentlyContinue } else { $env:NETOPS_SKIP_LIVE_HW = $oldSkipHw }
    if ($testCode -ne 0) {
        Write-Host "ERROR: unit tests failed (exit $testCode)"
    }

    Write-Host "[3/5] coverage report (fail-under $FailUnder%)"
    $reportCode = Invoke-Py -Arguments @('-m', 'coverage', 'report', '--fail-under', "$FailUnder")
    if ($reportCode -ne 0) {
        Write-Host "ERROR: coverage report failed (exit $reportCode); required threshold: $FailUnder%"
    }

    $xmlCode = 0
    if ($NoXml) {
        Write-Host '[4/5] coverage xml skipped (-NoXml)'
    } else {
        Write-Host '[4/5] coverage xml -> artifacts/coverage.xml'
        $xmlCode = Invoke-Py -Arguments @('-m', 'coverage', 'xml')
        if ($xmlCode -ne 0) {
            Write-Host "ERROR: coverage xml failed (exit $xmlCode)"
        } elseif (-not (Test-Path -LiteralPath $xmlPath)) {
            Write-Host 'ERROR: coverage xml reported success but artifacts/coverage.xml is missing'
            $xmlCode = 1
        }
    }

    $htmlCode = 0
    if ($NoHtml) {
        Write-Host '[5/5] coverage html skipped (-NoHtml)'
    } else {
        Write-Host '[5/5] coverage html -> artifacts/htmlcov'
        $htmlCode = Invoke-Py -Arguments @('-m', 'coverage', 'html')
        if ($htmlCode -ne 0) {
            Write-Host "ERROR: coverage html failed (exit $htmlCode)"
        } elseif (-not (Test-Path -LiteralPath (Join-Path $htmlDir 'index.html'))) {
            Write-Host 'ERROR: coverage html reported success but artifacts/htmlcov/index.html is missing'
            $htmlCode = 1
        }
    }

    $failure = 0
    if ($testCode -ne 0) { $failure = $testCode }
    elseif ($reportCode -ne 0) { $failure = $reportCode }
    elseif ($xmlCode -ne 0) { $failure = $xmlCode }
    elseif ($htmlCode -ne 0) { $failure = $htmlCode }

    if ($failure -ne 0) {
        Write-Host "COVERAGE FAILED (exit $failure)"
        exit $failure
    }
    Write-Host "COVERAGE OK: unit tests passed; source-only threshold $FailUnder% met."
    if (-not $NoXml) { Write-Host '  XML : artifacts/coverage.xml' }
    if (-not $NoHtml) { Write-Host '  HTML: artifacts/htmlcov/index.html' }
    exit 0
}
finally {
    Pop-Location
}
