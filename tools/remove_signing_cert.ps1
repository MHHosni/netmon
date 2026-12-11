<#
  Removes the NetMon personal code-signing certificate made by tools\make_signing_cert.ps1 from your account:
  the certificate and its private key (Cert:\CurrentUser\My), and the trusted copies in
  Cert:\CurrentUser\Root and Cert:\CurrentUser\TrustedPublisher. Clears NETMON_SIGN_THUMBPRINT.
  Programs already signed with it keep their signature, but Windows no longer trusts it.

  Run:  powershell -NoProfile -ExecutionPolicy Bypass -File tools\remove_signing_cert.ps1
#>
$ErrorActionPreference = 'Stop'
$Subject = 'CN=NetMon personal code signing'
$stores = 'Cert:\CurrentUser\My', 'Cert:\CurrentUser\Root', 'Cert:\CurrentUser\TrustedPublisher'
$found = 0
foreach ($store in $stores) {
    foreach ($c in @(Get-ChildItem $store | Where-Object { $_.Subject -eq $Subject })) {
        Write-Host "Removing $($c.Thumbprint) from $store"
        Remove-Item -LiteralPath $c.PSPath -DeleteKey -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $c.PSPath) { Remove-Item -LiteralPath $c.PSPath }
        $found++
    }
}
[Environment]::SetEnvironmentVariable('NETMON_SIGN_THUMBPRINT', $null, 'User')
if ($found) { Write-Host 'Done. The NetMon signing certificate was removed.' }
else { Write-Host 'No NetMon signing certificate was found. NETMON_SIGN_THUMBPRINT is cleared.' }
