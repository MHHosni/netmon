<#
  Creates a personal code-signing certificate for NetMon builds on THIS PC and THIS Windows account.

  - The certificate and its private key live in your user certificate store (Cert:\CurrentUser\My). The key is
    marked non-exportable and is never written to a file.
  - Its public part is added to your account's Trusted Root and Trusted Publishers stores, so Windows on this PC
    accepts files signed with it. Windows asks you to confirm adding the root certificate: check that the
    name is "NetMon personal code signing" and that the thumbprint matches the one printed below.
  - Nothing is changed for other accounts or machine-wide. Other PCs will still show "Unknown publisher".
  - It sets NETMON_SIGN_THUMBPRINT for your account so Build-EXE.bat signs NetMon.exe and the setup.

  Undo with tools\remove_signing_cert.ps1.
  Run:  powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_signing_cert.ps1
#>
$ErrorActionPreference = 'Stop'
$Subject = 'CN=NetMon personal code signing'

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert) {
    Write-Host "Using the existing certificate (valid until $($cert.NotAfter.ToString('yyyy-MM-dd')))."
} else {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
        -CertStoreLocation 'Cert:\CurrentUser\My' -KeyExportPolicy NonExportable `
        -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyUsage DigitalSignature `
        -NotAfter (Get-Date).AddYears(5)
    Write-Host 'Created a new code-signing certificate.'
}
$thumb = $cert.Thumbprint
Write-Host "Thumbprint: $thumb"

# Public certificate only (no private key), kept next to the kit so you can inspect or re-import it.
$dir = Join-Path (Split-Path -Parent $PSScriptRoot) 'signing'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$cer = Join-Path $dir 'NetMon-codesign.cer'
Export-Certificate -Cert $cert -FilePath $cer -Type CERT | Out-Null

foreach ($store in 'Root', 'TrustedPublisher') {
    $path = "Cert:\CurrentUser\$store"
    if (-not (Get-ChildItem $path | Where-Object Thumbprint -eq $thumb)) {
        Write-Host "Adding it to your $store store..."
        Import-Certificate -FilePath $cer -CertStoreLocation $path | Out-Null
    }
}

[Environment]::SetEnvironmentVariable('NETMON_SIGN_THUMBPRINT', $thumb, 'User')
Write-Host ''
Write-Host 'Done. NETMON_SIGN_THUMBPRINT is set for your account.'
Write-Host 'Open a NEW Command Prompt or File Explorer window, then run Build-EXE.bat: it signs NetMon.exe and the setup.'
