# Requires GitHub CLI; authenticate to access a draft release.
$ErrorActionPreference = 'Stop'
$version = if ($env:RADAR_CVE_VERSION) { $env:RADAR_CVE_VERSION } else { 'v0.2.4' }
if ($version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$') { throw 'Invalid release version' }
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'Install GitHub CLI first.' }
gh auth status 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw "This helper requires GitHub CLI authentication. Run gh auth login or set GH_TOKEN. Public assets can also be downloaded directly from GitHub Releases." }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('radar-cve-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $file = "radar-cve-$version-x86_64-pc-windows-msvc.exe"
    gh release download $version -R dongsinhho/radar-cve -D $tmp -p $file -p SHA256SUMS
    if ($LASTEXITCODE -ne 0) { throw 'Release download failed' }
    $line = Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { $_.EndsWith("  $file") }
    if (@($line).Count -ne 1) { throw 'Checksum entry missing or ambiguous' }
    if ((Get-FileHash (Join-Path $tmp $file) -Algorithm SHA256).Hash -ne $line.Substring(0,64)) { throw 'Checksum mismatch' }
    gh attestation verify (Join-Path $tmp $file) -R dongsinhho/radar-cve
    if ($LASTEXITCODE -ne 0) { throw 'Provenance verification failed' }
    & (Join-Path $tmp $file) scan @args
    $code = $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
exit $code
