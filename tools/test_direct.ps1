# SPDX-License-Identifier: GPL-3.0-only
# Synthetic targets only. No Hyper-V, password dialog, remoting or build.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/direct.ps1"

$vmId = [guid]::NewGuid()
$diskId = [guid]::NewGuid()
$diskPath = 'D:\fixture\empty.vhdx'
$target = @{ Name='fixture'; Id=$vmId; DiskId=$diskId; DiskPath=$diskPath }
$vm = [pscustomobject]@{ Name='fixture'; Id=$vmId; State='Running'; Generation=2 }
$hd = [pscustomobject]@{ VMId=$vmId; DiskNumber=$null; Path=$diskPath }
$vhd = [pscustomobject]@{ DiskIdentifier=$diskId; Path=$diskPath; Size=160GB
    Attached=$true; VhdType='Dynamic'; ParentPath=$null }
$script:fault = ''
$script:passed = 0
function Get-VM { $vm }
function Get-VMHardDiskDrive { $hd; if ($script:fault -eq 'extra') { $hd } }
function Get-VHD { $vhd }
function Get-VMFirmware { @{ SecureBoot='On' } }
function Get-VMSecurity { @{ TpmEnabled=($script:fault -ne 'tpm') } }
function Get-VMNetworkAdapter {
    if ($script:fault -eq 'unknown') { throw 'query failed' }
    if ($script:fault -eq 'nic') { 'disconnected' }
}
function Expect-Rejection([scriptblock]$Action) {
    try { & $Action } catch { $script:passed++; return }
    throw 'unexpected acceptance'
}
Assert-DirectVM @target
$script:passed++
foreach ($f in 'extra','tpm','unknown','nic') {
    $script:fault = $f
    Expect-Rejection { Assert-DirectVM @target }
}
$script:fault = ''
$vm.State='Off'
Expect-Rejection { Assert-DirectVM @target }
$vm.State='Running'
foreach ($key in 'Name','Id','DiskId','DiskPath') {
    $bad=$target.Clone()
    $bad[$key]=[guid]::NewGuid()
    Expect-Rejection { Assert-DirectVM @bad }
}
$hd.DiskNumber=0
Expect-Rejection { Assert-DirectVM @target }
$hd.DiskNumber=$null
$vhd.ParentPath='unexpected'
Expect-Rejection { Assert-DirectVM @target }
$vhd.ParentPath=$null
Assert-DirectReport 'CHECKED stage=92 graph=44' $false
$script:passed++
Expect-Rejection { Assert-DirectReport 'CHECKED stage=92 graph=44' $true }
Expect-Rejection { Assert-DirectReport "CHECKED stage=92 graph=44 exfil" $false }
Expect-Rejection { Assert-DirectReport "CHECKED stage=92 graph=44$([char]10)" $false }
# Local synthetic inventory. Fail before opening a payload or making a session.
$dir = Join-Path ([IO.Path]::GetTempPath()) ('vg-fixture-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $dir)
$inventory = Join-Path $dir 'SHA256SUMS.txt'
$archive = Join-Path $dir 'test.zip'
try {
    foreach ($entry in 'cargo/git/db/../extra','cargo/registry/cache/a:b','third_party/portmaster/LICENSE') {
        $line = ('a'*64) + '  ' + $entry
        [IO.File]::WriteAllText($inventory, $line)
        $pin = (Get-FileHash -LiteralPath $inventory).Hash
        Expect-Rejection { New-DirectArchive $dir $pin $archive }
    }
    Expect-Rejection { New-DirectArchive $dir ('0'*64) $archive }
    if ([IO.File]::Exists($archive)) { throw 'Unexpected archive' }
} finally {
    [IO.File]::Delete($inventory)
    [IO.Directory]::Delete($dir)
}

# Mock all transport operations and never evaluate a guest script block on the host.
$script:trace = ''
function New-DirectArchive { $script:trace+='pack '; 'A'*64 }
function Get-Credential { $script:trace+='prompt '; 'fixture' }
function New-PSSession {
    param($VMId, $Credential)
    if ($VMId -ne $target.Id -or $Credential -ne 'fixture') { throw 'Target binding' }
    $script:trace+='open '
    if ($script:fault -eq 'foreign') { $VMId=[guid]::NewGuid() }
    @{ VMId=$VMId; State='Opened' }
}
function Copy-Item {
    param($LiteralPath,$ToSession,$Destination,$FromSession)
    if ($FromSession) {
        if ($FromSession.VMId -ne $target.Id -or $ToSession -or !$LiteralPath.EndsWith('\probe.txt') -or
            $Destination -eq $script:sample -or [IO.File]::Exists($Destination)) { throw 'wrong return path' }
        $script:trace+='return '
        $script:returned=$Destination
        if ($script:fault -eq 'emptyReturn') { return }
        $data=[IO.File]::ReadAllBytes($script:sample)
        if ($script:fault -eq 'badReturn') { $data[0]=$data[0] -bxor 1 }
        if ($script:fault -eq 'shortReturn') { $data=$data[0..20] }
        [IO.File]::WriteAllBytes($Destination,$data)
        if ($script:fault -eq 'copyError') { throw 'interrupted transfer' }
        if ($script:fault -eq 'returnNic') { $script:fault='nic' }
        return
    }
    if ($ToSession.VMId -ne $target.Id) { $script:trace+='foreign '; throw 'copy' }
    if ($Destination.EndsWith('\probe.txt')) {
        $script:trace+='probe '
        $script:sample=$LiteralPath
        if ([IO.File]::ReadAllText($LiteralPath) -cnotmatch '\A[0-9a-f]{32}\z') { throw 'payload' }
        $script:expected=(Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash
        if ($script:fault -eq 'probeNic') { $script:fault='nic' }
        return
    }
    if (!$Destination.EndsWith('\inputs.zip')) { throw 'wrong file' }
    $script:trace+='copy '
    if ($script:fault -eq 'late') { $script:fault='nic' }
}
function Invoke-Command {
    param($Session, $ScriptBlock, $ArgumentList)
    if ($Session.VMId -ne $target.Id) { throw 'Session identity' }
    if ($script:trace.EndsWith('open ')) {
        $script:trace+='identity '
        $facts=[pscustomobject]@{ Ready=$true; Local=$true; Member=$true; Admin=$false }
        switch ($script:fault) {
            'audit' { $facts.Ready=$false }
            'online' { $facts.Local=$false }
            'disabled' { $facts.Member=$false }
            'admin' { $facts.Admin=$true }
            'unknownAdmin' { $facts.Admin=$null }
            'string' { $facts.Admin='false' }
            'multi' { $facts }
        }
        return $facts
    }
    if ($script:trace.EndsWith('identity ')) {
        $script:trace+='profile '
        if ($script:fault -eq 'profile') { throw 'profile unavailable' }
        return ('C:\Temp\vg-' + $ArgumentList[0])
    }
    if ($script:trace.EndsWith('probe ')) {
        $script:trace+='hash '
        if ($script:fault -eq 'mismatch') { return ('0'*64) }
        if ($script:fault -eq 'duplicate') { $script:expected }
        if ($script:fault -eq 'afterHash') { $script:fault='nic' }
        return $script:expected
    }
    $script:trace+='check '
    if ($script:fault -eq 'reply') { return "other" }
    if ($script:fault -eq 'end') { $script:fault='nic' }
    if ($ArgumentList[2]) { return ('BUILT helper=' + ('A'*64) + ' driver=' + ('B'*64)) }
    'CHECKED stage=92 graph=44'
}
function Remove-PSSession { $script:trace+='close ' }
$opts=@{Target=$target; Media='D:\fixture'; InventorySha256=('A'*64)}
foreach ($case in 'nic','foreign','profile','late','reply','end','ok') {
    $script:trace=''
    $script:fault=$case
    if ($case -eq 'ok') {
        if ((Invoke-GuardDirect @opts) -cne 'CHECKED stage=92 graph=44') { throw 'report' }
        $script:passed++
    } else { Expect-Rejection { Invoke-GuardDirect @opts } }
    $want = switch ($case) {
        nic { '' }
        foreign { 'prompt open close ' }
        profile { 'prompt open identity profile close ' }
        late { 'prompt open identity profile probe hash return pack copy close ' }
        default { 'prompt open identity profile probe hash return pack copy check close ' }
    }
    if ($script:trace -ne $want) { throw "unexpected trace $case $script:trace" }
}
$script:trace=''
if ((Invoke-GuardDirect @opts -ReviewedBuild) -cnotmatch '^BUILT ') { throw 'build report' }
$script:passed++
foreach ($case in 'probeNic','mismatch','duplicate','afterHash','badReturn','shortReturn','emptyReturn','copyError','returnNic','ok') {
    $script:trace=''
    $script:fault=$case
    $script:sample=$null
    $script:returned=$null
    if ($case -eq 'ok') {
        $reply = @(Invoke-GuardDirect -Target $target -ProbeOnly)
        if ($reply.Count -ne 1 -or $reply[0] -cne "PROBED roundtrip=32 sha256=$script:expected") { throw 'probe report' }
        $script:passed++
    } else {
        Expect-Rejection { Invoke-GuardDirect -Target $target -ProbeOnly }
    }
    $want = if ($case -eq 'probeNic') { 'prompt open identity profile probe close ' }
            elseif ($case -in 'mismatch','duplicate','afterHash') { 'prompt open identity profile probe hash close ' }
            else { 'prompt open identity profile probe hash return close ' }
    if ($script:returned -and ([IO.File]::Exists($script:returned) -or
        [IO.Directory]::Exists([IO.Path]::GetDirectoryName($script:returned)))) { throw 'probe return residue' }
    if ($script:trace -ne $want -or !$script:sample -or [IO.File]::Exists($script:sample)) {
        throw "unexpected probe state $case $script:trace"
    }
}
$script:trace=''
Expect-Rejection { Invoke-GuardDirect @opts -ProbeOnly -ReviewedBuild }
if ($script:trace) { throw 'probe accepted a build' }
$script:fault='mismatch'
Expect-Rejection { Invoke-GuardDirect @opts -ReviewedBuild }
if ($script:trace -ne 'prompt open identity profile probe hash close ') { throw 'failed probe reached bundle' }
$script:trace=''
$script:fault='badReturn'
Expect-Rejection { Invoke-GuardDirect @opts -ReviewedBuild }
if ($script:trace -ne 'prompt open identity profile probe hash return close ') { throw 'failed return reached bundle' }
$script:trace=''
$script:fault=''
$other=@{ VMId=[guid]::NewGuid(); State='Opened' }
Expect-Rejection { Invoke-DirectProbe $other $target 'C:\fixture' }
if ($script:trace) { throw 'foreign probe session' }
foreach ($case in 'audit','online','disabled','admin','unknownAdmin','string','multi') {
    $script:fault=$case
    $script:trace=''
    Expect-Rejection { Invoke-GuardDirect -Target $target -ProbeOnly }
    if ($script:trace -ne 'prompt open identity close ') { throw "identity gate $case" }
}
"Direct offline: $script:passed passed"
