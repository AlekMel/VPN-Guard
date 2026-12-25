# SPDX-License-Identifier: GPL-3.0-only
# Run in a fresh pwsh process. Offline tests and unsigned links only.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Name,
      [Parameter(Mandatory)][string]$LocalLink,
      [string]$HelperLib)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot
$k=Join-Path $root kernel
if (!$HelperLib) {$HelperLib=Join-Path $k 'c_helper\x64\c_helper.lib'}
$helper=Get-Item -LiteralPath $HelperLib
if ($helper.Name -ne 'c_helper.lib' -or $helper.PSIsContainer) {throw 'Expected c_helper.lib'}
$link=(Resolve-Path -LiteralPath $LocalLink).Path
foreach ($suffix in 'lab','normal','cargo') {
    if (Test-Path -LiteralPath "$root\work\$Name-$suffix") {throw 'Use a fresh build name'}
}
$paths=@('CARGO_TARGET_DIR','CARGO_INCREMENTAL','CARGO_PROFILE_RELEASE_DEBUG',
         'CARGO_ENCODED_RUSTFLAGS','LIB','TEMP','TMP')
$saved=@{}
foreach ($key in $paths) {$saved[$key]=[Environment]::GetEnvironmentVariable($key)}
Push-Location $k
try {
    $out=(New-Item -ItemType Directory -Path "$root\work\$Name-cargo").FullName
    $env:TEMP=$out
    $env:TMP=$out
    $env:CARGO_TARGET_DIR="$out\tests"
    $env:CARGO_INCREMENTAL='0'
    $env:CARGO_PROFILE_RELEASE_DEBUG='0'
    $env:LIB=$helper.DirectoryName+';'+$env:LIB
    # Only the userspace test harness unwinds. Staticlib needs rustc's
    # native search path in addition to the MSVC linker search path.
    $native='-Lnative='+$helper.DirectoryName
    $env:CARGO_ENCODED_RUSTFLAGS='-Cpanic=unwind'+[char]31+$native
    cargo test --release --locked --offline -p wdk --features ale-lab --lib
    if ($LASTEXITCODE) {throw 'WDK tests failed'}
    $env:CARGO_TARGET_DIR="$out\target"
    $env:CARGO_ENCODED_RUSTFLAGS='-Cpanic=abort'+[char]31+$native
    foreach ($mode in 'lab','normal') {
        $extra=@()
        if ($mode -eq 'lab') {$extra=@('--features','ale-lab')}
        cargo build --release --locked --offline -p driver --config 'profile.release.package.driver.debug=2' @extra
        if ($LASTEXITCODE) {throw "Driver build failed $mode"}
        $lib="$env:CARGO_TARGET_DIR\x86_64-pc-windows-msvc\release\driver.lib"
        & "$PSScriptRoot\link_driver.ps1" -LocalLink $link -BuildName "$Name-$mode" -DriverLib $lib -HelperLib $helper.FullName
    }
} finally {
    Pop-Location
    foreach ($key in $paths) {[Environment]::SetEnvironmentVariable($key,$saved[$key],'Process')}
}
