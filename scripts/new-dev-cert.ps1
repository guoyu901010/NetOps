#requires -Version 5.1
<#
.SYNOPSIS
    Create/replace the local NetOps dev code-signing certificate (RSA 3072, SHA-256, 2 years).
.DESCRIPTION
    Creates a self-signed code-signing cert in CurrentUser\My with subject
    'CN=NetOps Local Code Signing' and exports its public part to
    packaging\dev-signing\NetOps-Local-CodeSigning.cer.  It does NOT add the cert to any
    trust store - run scripts\install-dev-cert.ps1 interactively for that (Windows asks for
    confirmation).  Existing same-subject certs in CurrentUser\My are left alone; the build
    auto-detects the one with the latest NotAfter.
#>
param([switch]$KeepOld)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $root 'packaging\dev-signing'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
if (-not $KeepOld) {
    Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq 'CN=NetOps Local Code Signing' } | Remove-Item -ErrorAction SilentlyContinue
}
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=NetOps Local Code Signing' `
    -CertStoreLocation 'Cert:\CurrentUser\My' -KeyExportPolicy Exportable -KeyAlgorithm RSA `
    -KeyLength 3072 -HashAlgorithm SHA256 -KeyUsage DigitalSignature -NotAfter (Get-Date).AddYears(2)
$cer = Join-Path $outDir 'NetOps-Local-CodeSigning.cer'
Export-Certificate -Cert $cert -FilePath $cer -Type CERT | Out-Null
Write-Host "Created CN=NetOps Local Code Signing"
Write-Host "  SHA-1   : $($cert.Thumbprint)"
Write-Host "  NotAfter: $($cert.NotAfter.ToString('yyyy-MM-dd'))"
Write-Host "  public  : $cer"
Write-Host 'Next: scripts\install-dev-cert.ps1 (interactive; Windows confirmation), then build_dist.ps1.'