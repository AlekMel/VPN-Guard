# SPDX-License-Identifier: GPL-3.0-only
# No Hyper-V calls. Synthetic topology for the read-only lab preflight.
$ErrorActionPreference='Stop'
$vmKey=[guid]::NewGuid()
$pointKey=[guid]::NewGuid()
$switchKey=[guid]::NewGuid()
$peer=[guid]::NewGuid()
$plan=@{VmId=$vmKey;CheckpointId=$pointKey;SwitchId=$switchKey;RestoreDrillUtc=[datetimeoffset]::UtcNow.AddMinutes(-2);ConsoleChecked=$true;IsolationChecked=$true}
function Get-VM {param($Id) [pscustomobject]@{Id=$vmKey;Name='vg-lab';State='Running'}}
function Get-VMSnapshot {param($VM) [pscustomobject]@{Id=$pointKey;VMId=$vmKey;CreationTime=(Get-Date).AddHours(-1);SnapshotType='Standard'}}
function Get-VMSwitch {param($Id) [pscustomobject]@{Id=$switchKey;SwitchType=$kind}}
function Get-VMNetworkAdapter {param([switch]$All)
    [pscustomobject]@{VMId=$vmKey;SwitchId=$switchKey;Connected=$true;IsManagementOs=$false}
    if ($extra) {[pscustomobject]@{VMId=$peer;SwitchId=$switchKey;Connected=$true;IsManagementOs=$false}}
    if ($bridge) {[pscustomobject]@{VMId=$peer;SwitchId=[guid]::NewGuid();Connected=$true;IsManagementOs=$false}}
}
function Assert-GuardPreflight([bool]$expected) {
    $ok=$true
    try { $null=& "$PSScriptRoot/../lab/check-network.ps1" @plan } catch { $ok=$false; if($expected){throw} }
    if ($expected -ne $ok) {throw 'Unexpected acceptance of topology.'}
}
$kind='Private';$extra=$false;$bridge=$false
Assert-GuardPreflight $true
$kind='External';Assert-GuardPreflight $false
$kind='Private';$extra=$true;Assert-GuardPreflight $false
$plan.PeerIds=@($peer);Assert-GuardPreflight $true
$bridge=$true;Assert-GuardPreflight $false
$bridge=$false;$plan.CheckpointId=[guid]::NewGuid();Assert-GuardPreflight $false
$plan.CheckpointId=$pointKey;$plan.RestoreDrillUtc=[datetimeoffset]::UtcNow.AddHours(-2);Assert-GuardPreflight $false
$plan.RestoreDrillUtc=[datetimeoffset]::UtcNow.AddMinutes(-1);$plan.IsolationChecked=$false;Assert-GuardPreflight $false
'8 synthetic checks passed.'
