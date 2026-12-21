# NetOps Windows code signing helper (optional delivery step).
#
# No certificate is shipped with NetOps. Provide either:
#   -Pfx <file.pfx> -PfxPassword <password>     (preferred; uses signtool.exe when present, else Set-AuthenticodeSignature)
#   -Thumbprint <sha1-thumbprint>                (certificate in CurrentUser\My or LocalMachine\My with private key)
# Timestamp URL can be overridden with -TimestampUrl; pass -TimestampUrl '' to skip timestamping (tests/offline).
# Without -Pfx/-Thumbprint the script only reports the current Authenticode status and exits 0 (unsigned).
param(
    [string]$Pfx = '',
    [string]$PfxPassword = '',
    [string]$Thumbprint = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string[]]$Files = @(),
    [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Files -or $Files.Count -eq 0) {
    $candidates = @("$root\dist\NetOps\NetOps.exe", "$root\dist\NetOps-Setup.exe")
    $Files = @($candidates | Where-Object { Test-Path -LiteralPath $_ })
}
if (-not $Files -or $Files.Count -eq 0) { Write-Host 'sign_dist: no files found (build first)'; exit 0 }

function Show-Signature([string]$path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    $subject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '(none)' }
    Write-Host ("  signature: {0} | status={1} | signer={2}" -f (Split-Path -Leaf $path), $sig.Status, $subject)
    return $sig
}

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $roots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path $env:ProgramFiles 'Windows Kits\10\bin')
    ) | Where-Object { $_ -and (Test-Path $_) }
    foreach ($r in $roots) {
        $hit = Get-ChildItem -Path $r -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}

$wanted = @($Files | Where-Object { Test-Path -LiteralPath $_ })
if (-not $wanted) { throw 'sign_dist: none of the requested files exist' }

if ($VerifyOnly -or (-not $Pfx -and -not $Thumbprint)) {
    Write-Host 'NetOps code signing: no certificate supplied (shipping unsigned) - current Authenticode status:'
    $bad = 0
    foreach ($f in $wanted) { $s = Show-Signature $f; if ($s.SignerCertificate) { } else { $bad++ } }
    if ($VerifyOnly) { if ($bad -gt 0) { exit 2 } else { exit 0 } }
    exit 0
}

$signtool = Find-SignTool
$failed = 0
if ($Pfx) {
    if (-not (Test-Path -LiteralPath $Pfx)) { throw "sign_dist: PFX not found: $Pfx" }
    if ($signtool) {
        Write-Host "sign_dist: signing with signtool $signtool (PFX)"
        foreach ($f in $wanted) {
            $args = @('sign', '/fd', 'sha256', '/f', $Pfx, '/fd', 'sha256')
            if ($PfxPassword) { $args += @('/p', $PfxPassword) }
            if ($TimestampUrl) { $args += @('/tr', $TimestampUrl, '/td', 'sha256') }
            $args += $f
            & $signtool @args
            if ($LASTEXITCODE -ne 0) { $failed++ }
        }
    } else {
        Write-Host 'sign_dist: signtool not found; using Set-AuthenticodeSignature (PFX)'
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Pfx, $PfxPassword)
        foreach ($f in $wanted) {
            if ($TimestampUrl) { Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -TimestampServer $TimestampUrl -HashAlgorithm SHA256 }
            else { Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -HashAlgorithm SHA256 }
        }
    }
} else {
    $cert = $null
    foreach ($store in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')) {
        $c = Get-ChildItem -Path $store -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $Thumbprint } | Select-Object -First 1
        if ($c) { $cert = $c; break }
    }
    if (-not $cert) { throw "sign_dist: certificate thumbprint not found: $Thumbprint" }
    if (-not $cert.HasPrivateKey) { throw 'sign_dist: certificate has no private key' }
    Write-Host "sign_dist: signing with certificate $($cert.Subject) (thumbprint $Thumbprint)"
    foreach ($f in $wanted) {
        if ($TimestampUrl) { Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -TimestampServer $TimestampUrl -HashAlgorithm SHA256 }
        else { Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert -HashAlgorithm SHA256 }
    }
}

Write-Host 'sign_dist: verification after signing:'
foreach ($f in $wanted) {
    $s = Show-Signature $f
    if (-not $s.SignerCertificate) { $failed++ }
}
if ($failed -gt 0) { Write-Error "sign_dist: $failed file(s) failed to sign"; exit 1 }
exit 0