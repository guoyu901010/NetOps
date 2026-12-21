#requires -Version 5.1
<#
.SYNOPSIS
    Trust the local NetOps dev code-signing certificate for the current user.
.DESCRIPTION
    Adds the public .cer to CurrentUser\Root and CurrentUser\TrustedPublisher via certutil.
    Windows shows a security confirmation dialog for the Root store; the user must approve it.
    Run this interactively (not in a non-interactive/automation session).
.NOTES
    Dev/internal use only. Never ship this dev certificate as a public trust root.
#>
param(
    [string]$CertPath = ''
)
$ErrorActionPreference = 'Stop'
# Works both from the repo (scripts\install-dev-cert.ps1) and from the shipped copy
# (dist\NetOps\dev-signing\install-dev-cert.ps1, next to the .cer).
$candidates = @(
    $CertPath,
    (Join-Path $PSScriptRoot 'NetOps-Local-CodeSigning.cer'),
    (Join-Path (Split-Path -Parent $PSScriptRoot) 'packaging\dev-signing\NetOps-Local-CodeSigning.cer'),
    (Join-Path (Split-Path -Parent $PSScriptRoot) 'dev-signing\NetOps-Local-CodeSigning.cer')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
if (-not $candidates) { throw 'Certificate not found. Pass -CertPath <path-to NetOps-Local-CodeSigning.cer>.' }
$cer = (Resolve-Path -LiteralPath ($candidates | Select-Object -First 1)).Path
$thumb = (Get-FileHash -LiteralPath $cer -Algorithm SHA1).Hash
# certutil uses SHA-1 hash; Get-FileHash on a DER cert matches the cert thumbprint.
Write-Host 'Importing dev code-signing certificate into CurrentUser trust stores ...'
Write-Host "  certificate : $cer"
Write-Host '  subject     : CN=NetOps Local Code Signing'
Write-Host "  SHA-1       : $thumb"
Write-Host '  Windows may show a security warning for the Root store - review the thumbprint and choose Yes.'
& certutil.exe -user -addstore -f Root $cer
if ($LASTEXITCODE -ne 0) { throw "certutil Root import failed (exit $LASTEXITCODE)" }
& certutil.exe -user -addstore -f TrustedPublisher $cer
if ($LASTEXITCODE -ne 0) { throw "certutil TrustedPublisher import failed (exit $LASTEXITCODE)" }
Write-Host 'Done. Signed NetOps files should now report Authenticode status Valid on this machine.'
Write-Host 'Remove with: scripts\uninstall-dev-cert.ps1'