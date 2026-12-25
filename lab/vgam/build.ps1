# SPDX-License-Identifier: GPL-3.0-only
# Run from project root, PowerShell 7. Build only. No signing or installation.
param([Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Name,
      [Parameter(Mandatory)][string]$LocalLink,
      [switch]$AppEvents)
$ErrorActionPreference='Stop'
$env:CARGO_INCREMENTAL='0'
$env:CARGO_PROFILE_RELEASE_DEBUG='0'
$env:CARGO_ENCODED_RUSTFLAGS="-Ctarget-feature=+crt-static$([char]31)-Clink-arg=/DEBUG:NONE"
$target='x86_64-pc-windows-msvc'
$root=(Resolve-Path "$PSScriptRoot/../..").Path
if ((Get-Location).Path -ne $root) { throw 'Run from project root' }
$out=New-Item -ItemType Directory "work/$Name"
$kit=New-Item -ItemType Directory "$out/guest"
foreach($role in 'image','carrier'){
    $flags=@()
    if($role -eq 'carrier'){$flags=@('--cfg','carrier')}
    rustc --edition 2024 --target $target -Cdebuginfo=0 -Clink-arg=/DEBUG:NONE -Ctarget-feature=+crt-static -O -Dwarnings @flags lab/vgam/idle.rs -o "$kit/vg-$role-test.exe"
    if($LASTEXITCODE){throw 'idle build failed'}
}
cargo build --release --offline --locked --target $target -p guard-runtime -p guard-ui --features guard-runtime/lab-vgam,guard-ui/lab-wfp --bin guard-service --bin guard-cli --example vgam-guest
if($LASTEXITCODE){throw 'lab build failed'}
$bin=(cargo metadata --no-deps --format-version 1 --offline --locked | ConvertFrom-Json).target_directory
foreach($file in 'guard-service.exe','guard-cli.exe','examples/vgam-guest.exe'){
    Copy-Item -LiteralPath "$bin/$target/release/$file" -Destination $kit
}
# Use the existing kernel toolchain cache. Both pairs are built from the same sources.
$p="$root/kernel"
$libs=Get-ChildItem "$p/target/$target/release/build" -Recurse -Filter *.rlib
$dlls=Get-ChildItem "$p/target/release/build" -Recurse -Filter *.dll
$paths=($libs+$dlls) | ForEach-Object {"-Ldependency=$($_.DirectoryName)"}
$extern=foreach($dep in 'wdk','protocol','num','smoltcp','windows_sys','num_traits','num_derive'){
    $lib=($libs+$dlls) | Where-Object Name -Match "^(lib)?$dep-" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if(!$lib){throw $dep}
    '--extern'; "$dep=$($lib.FullName)"
    Get-FileHash $lib.FullName | Export-Csv "$out/inputs.csv" -Append -NoTypeInformation
}
foreach($n in 'lab','normal'){
    $flags=@()
    if($n -eq 'lab'){$flags=@('--cfg','feature="app-lab"')}
    if($n -eq 'lab' -and $AppEvents){$flags+=@('--cfg','feature="app-events"')}
    rustc --edition 2021 --target $target --crate-name driver --crate-type staticlib -Cpanic=abort -Copt-level=2 -Cdebug-assertions=no -Cdebuginfo=2 "-Lnative=$p/c_helper/x64" @paths @extern kernel/driver/src/lib.rs @flags -o "$out/$n.lib"
    if($LASTEXITCODE){throw 'driver compile'}
    & ./tools/link_driver.ps1 -LocalLink $LocalLink -DriverLib "$out/$n.lib" -BuildName "$Name-$n"
}
python -B tools/check_app_result.py "$out-lab/VpnGuard.sys" "$out-lab/VpnGuard.pdb" "$out-normal/VpnGuard.sys" "$out-normal/VpnGuard.pdb" | Tee-Object "$out/record.json"
if($LASTEXITCODE){throw 'record mismatch'}
if($AppEvents){
    python -B lab/vgam/check_events.py "$out-lab/VpnGuard.sys" "$out-normal/VpnGuard.sys"
    if($LASTEXITCODE){throw 'event marker mismatch'}
}
Copy-Item -LiteralPath "$out-lab/VpnGuard.sys" -Destination $kit
Get-ChildItem $kit -File | Sort-Object Name | ForEach-Object { "$((Get-FileHash $_.FullName).Hash)  $($_.Name)" } | Set-Content -Encoding ascii "$out/unsigned.sha256"
Get-Content "$out/unsigned.sha256"
