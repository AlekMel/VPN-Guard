# SPDX-License-Identifier: GPL-3.0-only
# PowerShell 7. Uses one existing x64 MSVC target with guard-runtime dependencies.
param(
    [string] $Kernel = "$PSScriptRoot/../../kernel",
    [string] $Target = "$PSScriptRoot/../../target",
    [string] $Native
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $Kernel).Path.Replace('\','/')
if (!(Test-Path -LiteralPath "$root/driver/src/app_measure.rs") -or $root.Contains('"')) {
    throw 'Expected app-wdk kernel sources'
}
$libs = @(Get-ChildItem -LiteralPath $Target -Recurse -File -Filter 'libwindows_*.rlib')
$sys = @($libs | Where-Object Name -Like 'libwindows_sys-*.rlib')
if ($sys.Count -ne 1) {throw 'Select one cached guard-runtime build containing windows-sys'}
if (!$Native) {
    $metadata = Get-ChildItem -LiteralPath $Target -Recurse -File -Filter 'windows_x86_64_msvc-*.d'
    foreach ($dep in $metadata) {
        $line = Get-Content -LiteralPath $dep.FullName -First 1
        if ($line -match ': (.+windows_x86_64_msvc-0\.52\.\d+)[\\/]src[\\/]lib\.rs$') {
            $Native = Join-Path $Matches[1] lib
            break
        }
    }
}
if (!$Native -or !(Test-Path -LiteralPath "$Native/windows.0.52.0.lib")) {
    throw 'Pass -Native pointing at the existing windows_x86_64_msvc 0.52 import library directory'
}
$flags = @('--extern',"windows_sys=$($sys[0].FullName)",'-L',"native=$Native")
foreach ($dir in ($libs.DirectoryName | Sort-Object -Unique)) {
    $flags += @('-L',"dependency=$dir")
}
$dir = Join-Path $PSScriptRoot ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $test = Join-Path $dir tests.rs
    $exe = Join-Path $dir vgam.exe
    $src = Get-Content -Raw -LiteralPath "$PSScriptRoot/tests.rs"
    $src.Replace('../../kernel/',"$root/").Replace('pub mod client;', '#[path="../client.rs"] pub mod client;') |
        Set-Content -LiteralPath $test -Encoding utf8NoBOM
    rustc --edition 2024 --test $test @flags -D warnings -C debuginfo=0 -C strip=debuginfo -o $exe
    if ($LASTEXITCODE) {throw 'rustc failed'}
    & $exe --exact held_pair
    if ($LASTEXITCODE) {throw 'VGAM contract test failed'}
} finally {
    # Only the fresh per-run paths created above.
    foreach ($item in @($test,$exe,(Join-Path $dir vgam.pdb))) {
        if (Test-Path -LiteralPath $item) {Remove-Item -LiteralPath $item}
    }
    if (!(Get-ChildItem -LiteralPath $dir -Force)) {Remove-Item -LiteralPath $dir}
}
