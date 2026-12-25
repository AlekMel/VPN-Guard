# SPDX-License-Identifier: GPL-3.0-only
# Build from the project root. Only the synthetic tests execute here.
param([Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Name)
$ErrorActionPreference='Stop'
$root=(Resolve-Path "$PSScriptRoot/../../..").Path
if ($PWD.Path -ne $root) { throw 'Use the project root' }
$out="$root/work/$Name"
$stage="$out/client"
$env:RUSTUP_TOOLCHAIN='stable'
$env:RUSTUP_AUTO_INSTALL='0'
$env:CARGO_INCREMENTAL='0'
$env:CARGO_PROFILE_DEV_DEBUG='0'
$env:CARGO_PROFILE_TEST_DEBUG='0'
$env:CARGO_PROFILE_RELEASE_DEBUG='0'
$env:CARGO_TARGET_DIR="$root/target"
$target='x86_64-pc-windows-msvc'
python -B lab/vgam/check_events.py "$out/guest/VpnGuard.sys" "$out-normal/VpnGuard.sys"
if($LASTEXITCODE){throw 'sender mismatch'}
python -B lab/vgam/events/stage.py $stage
if($LASTEXITCODE){throw 'staging failed'}
Push-Location $stage
try {
    cargo metadata --offline --format-version 1 --filter-platform=$target | Out-Null
    if($LASTEXITCODE){throw 'metadata'}
    cargo test --offline --locked -p guard-runtime --lib --features lab-vgam windows::vgam_guest::
    if($LASTEXITCODE){throw 'tests'}
    $env:CARGO_ENCODED_RUSTFLAGS="-Ctarget-feature=+crt-static$([char]31)-Clink-arg=/DEBUG:NONE"
    cargo build --release --offline --locked --target $target -p guard-runtime --features lab-vgam --example vgam-guest
    if($LASTEXITCODE){throw 'client'}
} finally { Pop-Location }
$kit=New-Item -ItemType Directory "$out/paired"
foreach($file in 'guard-service.exe','guard-cli.exe','vg-image-test.exe','vg-carrier-test.exe','VpnGuard.sys'){
    Copy-Item -LiteralPath "$out/guest/$file" -Destination $kit
}
Copy-Item -LiteralPath "$root/target/$target/release/examples/vgam-guest.exe" -Destination $kit
Get-ChildItem $kit -File | Sort-Object Name | ForEach-Object { "$((Get-FileHash $_.FullName).Hash)  $($_.Name)" } | Set-Content -Encoding ascii "$out/paired.sha256"
Get-Content "$out/paired.sha256"
python -B lab/vgam/events/verify_pair.py $out --negative
if($LASTEXITCODE){throw 'paired kit mismatch'}
