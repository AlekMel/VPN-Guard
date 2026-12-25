# SPDX-License-Identifier: GPL-3.0-only
# User-mode only. No driver loading, WFP calls, registry or machine settings.
param([ValidateRange(1,1000)][int]$Runs=1)
$ErrorActionPreference='Stop'
$oldFlags=$env:RUSTFLAGS
Push-Location (Join-Path $PSScriptRoot '..')
try {
    # Compile bindings for libtest separately. The actual driver keeps panic=abort.
    $env:RUSTFLAGS='-Cpanic=unwind'
    $target='x86_64-pc-windows-msvc'
    $meta=cargo metadata --manifest-path kernel/Cargo.toml --locked --offline --format-version 1 | ConvertFrom-Json
    if($LASTEXITCODE){throw 'kernel metadata'}
    $imports=@($meta.packages | Where-Object name -eq 'windows_x86_64_msvc')
    if($imports.Count -ne 1){throw 'ambiguous windows import library'}
    $native=Join-Path (Split-Path $imports[0].manifest_path) 'lib'
    cargo build --manifest-path kernel/Cargo.toml --locked --offline -p windows-sys --target $target --release --target-dir work/device-fixtures
    if($LASTEXITCODE){throw 'fixture bindings'}
    $dir="work/device-fixtures/$target/release"
    $paths=@((Get-ChildItem $dir -Recurse -Filter *.rlib).DirectoryName | Sort-Object -Unique | ForEach-Object {"-Ldependency=$_"})
    rustc --edition 2021 --test tools/device_lifetime.rs --target $target --extern "windows_sys=$dir/libwindows_sys.rlib" @paths "-Lnative=$native" -o work/device-lifetime.exe
    if($LASTEXITCODE){throw 'fixture build'}
    foreach($n in 1..$Runs){
        $result=& ./work/device-lifetime.exe
        if($LASTEXITCODE){$result;throw "iteration $n"}
    }
    $result
    "Completed $Runs iterations"
} finally {
    $env:RUSTFLAGS=$oldFlags
    Pop-Location
}
