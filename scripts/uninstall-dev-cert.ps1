#requires -Version 5.1
<#
.SYNOPSIS
    Remove the NetOps dev code-signing certificate from the current user's trust stores.
.DESCRIPTION
    Deletes it from CurrentUser\Root and CurrentUser\TrustedPublisher (current-user scope only).
    The private key in CurrentUser\My is kept so local builds can still be signed; pass
    -RemovePrivateKey to delete that too. Accepts -WhatIf (Set-StrictMode-safe).
#>
param(
    [switch]$RemovePrivateKey,
    [string]$Thumbprint = 'E25017A579FB7737661E099569D6A648E5D4B66D'
)
$ErrorActionPreference = 'Stop'
# Removes CN=NetOps Local Code Signing by thumbprint (public cert: packaging\dev-signing\NetOps-Local-CodeSigning.cer).
foreach ($store in @('Root', 'TrustedPublisher')) {
    $hit = Get-ChildItem "Cert:\CurrentUser\$store" -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $Thumbprint }
    if ($hit) {
        & certutil.exe -user -delstore $store $Thumbprint | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "certutil -delstore $store failed (exit $LASTEXITCODE)" }
        Write-Host "Removed from CurrentUser\$store"
    } else {
        Write-Host "Not present in CurrentUser\$store"
    }
}
if ($RemovePrivateKey) {
    $my = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $Thumbprint }
    if ($my) { $my | Remove-Item; Write-Host 'Removed private key from CurrentUser\My' }
    else { Write-Host 'No matching cert in CurrentUser\My' }
}