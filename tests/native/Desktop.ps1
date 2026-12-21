param(
    [string]$BuildDir = 'build/native',
    [string]$PackageDir = 'build/packages/current'
)
$ErrorActionPreference = 'Stop'
$session = (Get-Process -Id $PID).SessionId
$shell = Get-Process explorer -ErrorAction SilentlyContinue | Where-Object SessionId -eq $session
if (!$shell -or ![Environment]::UserInteractive) {
    Write-Warning 'Desktop checks skipped because there is no interactive Explorer session.'
    exit 0
}
ctest --test-dir $BuildDir -C Release -L interactive --no-tests=error --output-on-failure
if ($LASTEXITCODE) { throw 'Interactive tests failed' }
$bin = Join-Path $BuildDir Release
if (!(Test-Path "$bin/tag_smoke.exe")) { $bin = $BuildDir }
$version = (Get-Content VERSION -Raw).Trim()
$zip = Join-Path $PackageDir "Teams-Always-Green-v$version-windows-x64.zip"
$destination = Join-Path $BuildDir launch
Expand-Archive -LiteralPath $zip -DestinationPath $destination -Force
$app = (Get-Item -LiteralPath "$destination/Teams Always Green.exe").FullName
& "$bin/tag_smoke.exe" $app
if ($LASTEXITCODE -eq 2) {
    $message = 'Skipped packaged launch because Teams Always Green is already running.'
    Write-Warning $message
    if ($env:GITHUB_STEP_SUMMARY) { $message >> $env:GITHUB_STEP_SUMMARY }
    exit 0
}
if ($LASTEXITCODE) { throw 'Packaged application smoke test failed' }
