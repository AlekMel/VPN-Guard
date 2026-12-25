# SPDX-License-Identifier: GPL-3.0-only
# Offline link only. Never sign, install or load the generated files.
[CmdletBinding()]
param([Parameter(Mandatory,ParameterSetName='Ewdk')][ValidatePattern('^[A-Za-z]:\\$')][string]$Ewdk,
      [Parameter(Mandatory,ParameterSetName='Installed')][string]$LocalLink,
      [Parameter(ParameterSetName='Installed')][string]$KitLib="${env:ProgramFiles(x86)}\Windows Kits\10\lib",
      [string]$DriverLib, [string]$HelperLib,
      [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$BuildName)
$ErrorActionPreference='Stop'
if($env:LINK -or $env:_LINK_){throw 'Unexpected link options'}
$root=Split-Path $PSScriptRoot
$dir=Join-Path $root "work\$BuildName"
if ($PSCmdlet.ParameterSetName -eq 'Installed') {
    $link=(Resolve-Path -LiteralPath $LocalLink).Path
    $kits=(Resolve-Path -LiteralPath $KitLib).Path
} else {
    $tools=Join-Path $Ewdk 'Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64'
    $link=Join-Path $tools 'link.exe'
    $kits=Join-Path $Ewdk 'Program Files\Windows Kits\10\lib'
}
if (!$DriverLib) {$DriverLib=Join-Path $root 'kernel\target\x86_64-pc-windows-msvc\release\driver.lib'}
if (!$HelperLib) {$HelperLib=Join-Path $root 'kernel\c_helper\x64\c_helper.lib'}
$libs=@(
    foreach($n in 'wdmsec','ndis','netio','fwpkclnt','BufferOverflowK','ntoskrnl','hal','wmilib'){
        Join-Path $kits "10.0.26100.0\km\x64\$n.lib"
    }
    foreach($n in 'WdfLdr','WdfDriverEntry'){Join-Path $kits "wdf\kmdf\x64\1.15\$n.lib"}
    $DriverLib
    $HelperLib
)
foreach($path in @($link)+$libs){if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing $path"}}
New-Item -ItemType Directory -Path $dir | Out-Null
$options=@("/OUT:$dir\VpnGuard.sys","/PDB:$dir\VpnGuard.pdb",'/PDBALTPATH:VpnGuard.pdb',
    '/MANIFEST:NO','/DRIVER','/INTEGRITYCHECK','/Brepro','/RELEASE','/VERSION:10.0',
    '/DEBUG:FULL','/MACHINE:X64','/ENTRY:FxDriverEntry','/OPT:REF','/INCREMENTAL:NO',
    '/SUBSYSTEM:NATIVE,6.01','/OPT:ICF','/NOLOGO','/NODEFAULTLIB','/SECTION:INIT,d',
    '/MERGE:_TEXT=.text','/MERGE:_PAGE=PAGE')
& $link @options @libs
if($LASTEXITCODE){throw "Link failed $LASTEXITCODE"}
& python "$PSScriptRoot\driver_symbols.py" "$dir\VpnGuard.sys" "$dir\VpnGuard.pdb" --require-integrity |
    Tee-Object -FilePath "$dir\pair.json"
if($LASTEXITCODE){throw 'Integrity or symbol mismatch'}
Get-FileHash -LiteralPath (@($link)+$libs+@("$dir\VpnGuard.sys","$dir\VpnGuard.pdb")) |
    Select-Object Path,Hash | Export-Csv -NoTypeInformation -Path "$dir\inputs-outputs.csv"
