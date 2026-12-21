# Run from the project root after cmake --install and cpack.
[CmdletBinding()]
param(
    [string]$PackageDir = 'build/packages/current',
    [string]$Stage = 'dist',
    [string]$Destination = 'build/verified'
)
$ErrorActionPreference = 'Stop'
$version = (Get-Content VERSION -Raw).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Expected a three-part VERSION' }
$name = "Teams-Always-Green-v$version-windows-x64.zip"
$notes = ((Get-Content RELEASE_NOTES.md -Raw) -split '(?m)^---\s*$', 2)[0].Trim()
if (($notes -split '\r?\n')[0] -cne "# Teams Always Green $version" -or
    !$notes.Contains($name) -or !(Get-Content README.md -Raw).Contains($name)) {
    throw 'Update the current release notes and README for the versioned ZIP'
}

$zip = Get-Item -LiteralPath (Join-Path $PackageDir $name)
$hash = (Get-FileHash $zip.FullName -Algorithm SHA256).Hash
if ((Get-Content -LiteralPath "$($zip.FullName).sha256" -Raw).Trim() -ne "$hash  $name") {
    throw 'Incorrect ZIP filename or SHA-256'
}
$archive = [IO.Compression.ZipFile]::OpenRead($zip.FullName)
try {
    $files = @('LICENSE', 'Teams Always Green.exe')
    if ($archive.Entries.Count -ne 2 -or
        (Compare-Object $files $archive.Entries.FullName -CaseSensitive)) {
        throw 'ZIP must contain exactly the executable and LICENSE at its root'
    }
} finally { $archive.Dispose() }
Expand-Archive -LiteralPath $zip.FullName -DestinationPath $Destination -Force
foreach ($file in $files) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $Destination $file)).Hash
    if ($actual -ne (Get-FileHash -LiteralPath (Join-Path $Stage $file)).Hash) {
        throw "Staged file differs from ZIP entry $file"
    }
}
if ((Get-FileHash (Join-Path $Destination LICENSE)).Hash -ne (Get-FileHash LICENSE).Hash) {
    throw 'Packaged license differs from the repository'
}
$app = Get-Item -LiteralPath (Join-Path $Destination 'Teams Always Green.exe')
$info = $app.VersionInfo
if ($info.ProductName -cne 'Teams Always Green' -or $info.OriginalFilename -cne $app.Name -or
    $info.ProductVersion -cne $version -or $info.FileVersion -cne "$version.0" -or
    "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)" -ne "$version.0") {
    throw 'Executable identity or version mismatch'
}
if ($app.Length -gt 256KB) { throw "Executable exceeds the 256 KiB budget ($($app.Length) bytes)" }
cmake "-DEXECUTABLE=$($app.FullName)" -P cmake/VerifyX64.cmake
if ($LASTEXITCODE) { throw 'Invalid architecture' }

$dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if (!$dumpbin) {
    $vswhere = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio/Installer/vswhere.exe'
    $tool = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' | Select-Object -First 1
    if (!$tool) { throw 'MSVC dumpbin.exe unavailable' }
    $dumpbin = Get-Command $tool
}
$output = & $dumpbin /dependents $app.FullName
if ($LASTEXITCODE) { throw 'Could not read dependencies' }
$dlls = @($output | ForEach-Object { if ($_ -match '^\s*(.+\.dll)\s*$') { $Matches[1] } })
$allowed = 'kernel32.dll','shell32.dll','user32.dll','gdi32.dll','advapi32.dll','wtsapi32.dll','d2d1.dll','dwrite.dll','dwmapi.dll'
if ('kernel32.dll' -notin $dlls) { throw 'Missing dependency list' }
foreach ($dll in $dlls) {
    if ($dll -notin $allowed) { throw "Unexpected dependency $dll" }
}
"Verified $name, SHA-256 $hash, $($app.Length) byte executable"
"Dependencies: $($dlls -join ', ')"
