# Checks every file of this NetMon release against MANIFEST.sha256 (SHA-256) before installing.
param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference = 'Stop'
$rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\') + '\'
$manifest = Join-Path $rootFull 'MANIFEST.sha256'
if (-not (Test-Path -LiteralPath $manifest)) { Write-Host '  MANIFEST.sha256 is missing - the package is incomplete.'; exit 2 }
$listed = @{}
$bad = New-Object System.Collections.Generic.List[string]
foreach ($line in Get-Content -LiteralPath $manifest) {
  if ($line -match '^\s*#' -or $line.Trim() -eq '') { continue }
  $parts = $line.Trim() -split '\s+', 2
  $expected = $parts[0].ToLower(); $rel = $parts[1]
  $path = [IO.Path]::GetFullPath((Join-Path $rootFull $rel))
  if (-not $path.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) { $bad.Add("$rel (invalid path)"); continue }
  $listed[$path.ToLower()] = $true
  if (-not (Test-Path -LiteralPath $path)) { $bad.Add("$rel (missing)"); continue }
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLower()
  if ($actual -ne $expected) { $bad.Add($rel) }
}
# Extra files inside the program folder that aren't in the manifest (e.g. a planted DLL)
Get-ChildItem -LiteralPath (Join-Path $rootFull 'NetMon') -Recurse -File | ForEach-Object {
  if (-not $listed.ContainsKey($_.FullName.ToLower())) { $bad.Add(($_.FullName.Substring($rootFull.Length)) + ' (not part of the release)') }
}
if ($bad.Count -gt 0) {
  Write-Host '  These files do not match the original release:'
  $bad | Select-Object -First 15 | ForEach-Object { Write-Host "    $_" }
  Write-Host '  Download or build NetMon again and unzip it into an empty folder.'
  exit 1
}
Write-Host "  Release verified: all $($listed.Count) files match their SHA-256 fingerprints."
exit 0
