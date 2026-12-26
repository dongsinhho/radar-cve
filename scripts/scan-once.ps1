# Public releases only. Verify both the checksum and GitHub provenance.
$ErrorActionPreference = 'Stop'
$version = if ($env:RADAR_CVE_VERSION) { $env:RADAR_CVE_VERSION } else { 'v0.2.4' }
if ($version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$') { throw 'Invalid release version' }
if (-not (Get-Command gh -CommandType Application -ErrorAction SilentlyContinue)) { throw 'Install GitHub CLI first.' }
$ghPath = (Get-Command gh -CommandType Application).Source
$helpText = & $ghPath attestation verify --help 2>$null | Out-String
if ($LASTEXITCODE -ne 0 -or $helpText -notmatch '--deny-self-hosted-runners') { throw 'GitHub CLI is too old for provenance verification. Update GitHub CLI from https://cli.github.com/.' }
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('radar-cve-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $file = "radar-cve-$version-x86_64-pc-windows-msvc.exe"
    $base = "https://github.com/dongsinhho/radar-cve/releases/download/$version"
    Invoke-WebRequest -TimeoutSec 120 -UseBasicParsing -Uri "$base/$file" -OutFile (Join-Path $tmp $file)
    Invoke-WebRequest -TimeoutSec 30 -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
    $line = Get-Content (Join-Path $tmp 'SHA256SUMS') | Where-Object { $_.EndsWith("  $file") }
    if (@($line).Count -ne 1) { throw 'Checksum entry missing or ambiguous' }
    $digest = (Get-FileHash (Join-Path $tmp $file) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($digest -ne $line.Substring(0,64)) { throw 'Checksum mismatch' }
    try {
        $response = Invoke-RestMethod -TimeoutSec 30 -Headers @{ Accept = 'application/vnd.github+json' } -Uri "https://api.github.com/repos/dongsinhho/radar-cve/attestations/sha256:$digest"
    } catch {
        throw "Could not fetch public attestations. Check your connection or wait for GitHub API rate limits to reset. $($_.Exception.Message)"
    }
    if (-not $response.attestations -or @($response.attestations).Count -eq 0) { throw 'No provenance attestations found' }
    $bundlePath = Join-Path $tmp 'bundles.jsonl'
    $bundleLines = @($response.attestations | ForEach-Object { $_.bundle | ConvertTo-Json -Depth 100 -Compress })
    [IO.File]::WriteAllLines($bundlePath, [string[]]$bundleLines, [Text.UTF8Encoding]::new($false))
    Write-Host 'Verifying release provenance (timeout: 90 seconds)...'
    $binaryPath = Join-Path $tmp $file
    $verifyArgs = @('attestation', 'verify', ('"{0}"' -f $binaryPath), '--bundle', ('"{0}"' -f $bundlePath),
        '-R', 'dongsinhho/radar-cve', '--signer-workflow', 'dongsinhho/radar-cve/.github/workflows/release.yml', '--deny-self-hosted-runners')
    $verify = [Diagnostics.Process]::new()
    try {
        $verify.StartInfo.FileName = $ghPath
        $verify.StartInfo.Arguments = $verifyArgs -join ' '
        $verify.StartInfo.UseShellExecute = $false
        $verify.StartInfo.CreateNoWindow = $true
        [void]$verify.Start()
        if (-not $verify.WaitForExit(90000)) {
            try { $verify.Kill() } catch [InvalidOperationException] { if (-not $verify.HasExited) { throw } }
            [void]$verify.WaitForExit(5000)
            throw 'Provenance verification timed out. Check your connection and try again.'
        }
        if ($verify.ExitCode -ne 0) { throw 'Provenance verification failed' }
    } finally {
        $verify.Dispose()
    }
    & (Join-Path $tmp $file) scan @args
    $code = $LASTEXITCODE
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
exit $code
