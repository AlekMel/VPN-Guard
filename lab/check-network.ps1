# SPDX-License-Identifier: GPL-3.0-only
# Run only from a Hyper-V administration session already authorized for the lab.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$VmId,
    [Parameter(Mandatory)][guid]$CheckpointId,
    [Parameter(Mandatory)][guid]$SwitchId,
    [guid[]]$PeerIds=@(),
    [Parameter(Mandatory)][datetimeoffset]$RestoreDrillUtc,
    [Parameter(Mandatory)][switch]$ConsoleChecked,
    [Parameter(Mandatory)][switch]$IsolationChecked,
    [pscredential]$GuestCredential,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CliSha256
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$ConsoleChecked -or !$IsolationChecked -or $RestoreDrillUtc -gt [datetimeoffset]::UtcNow) {
    throw 'Require independent console, isolated topology and completed recovery drill.'
}
if (@($VmId,$CheckpointId,$SwitchId)+$PeerIds -contains [guid]::Empty) {throw 'Missing identity.'}
function Confirm-GuardLab {
    $vm = Get-VM -Id $VmId
    if ($vm.Name -cne 'vg-lab' -or $vm.Id -ne $VmId -or $vm.State -ne 'Running') {throw 'Wrong VM or state.'}
    $point = @(Get-VMSnapshot -VM $vm | Where-Object Id -EQ $CheckpointId)
    if ($point.Count -ne 1 -or $point[0].VMId -ne $VmId -or $point[0].SnapshotType -ne 'Standard' -or
        $point[0].CreationTime.ToUniversalTime() -gt $RestoreDrillUtc.UtcDateTime) {throw 'Checkpoint not verified by this drill.'}
    $sw=Get-VMSwitch -Id $SwitchId
    if ($sw.SwitchType -ne 'Private' -or $sw.Id -ne $SwitchId) {throw 'Expected dedicated private switch.'}
    $approved=@($VmId)+$PeerIds
    $cards=@(Get-VMNetworkAdapter -All)
    foreach ($id in $approved) {
        $attached=@($cards | Where-Object VMId -EQ $id)
        if (!$attached.Count) {throw 'No visible lab adapter.'}
        foreach ($card in $attached) {
            if (!$card.Connected -or $card.SwitchId -ne $SwitchId) {throw 'Unexpected or disconnected lab adapter.'}
        }
    }
    foreach ($card in $cards) {
        if ($card.SwitchId -eq $SwitchId -and ($card.IsManagementOs -or $card.VMId -notin $approved)) {
            throw 'Unexpected peer on lab switch.'
        }
    }
}
Confirm-GuardLab
if (!$GuestCredential) {
    'Topology checks complete. No guest operation or restore performed.'
    return
}
if (!$CliSha256) {throw 'Require the trusted CLI digest from the local build.'}
# PowerShell Direct uses the verified VM ID. No host paths or command text from the guest.
$result=Invoke-Command -VMId $VmId -Credential $GuestCredential -ArgumentList $CliSha256 -ScriptBlock {
    param($Expected)
    $ErrorActionPreference='Stop'
    $exe='C:\VpnGuardLab\guard-cli.exe'
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $Expected) {throw 'Unexpected guest CLI.'}
    $raw=& $exe status
    if ($LASTEXITCODE -ne 6) {throw 'Unexpected diagnostic status.'}
    $s=$raw | ConvertFrom-Json
    if ($s.preview -ne $false -or $s.protection_verified -ne $false -or $null -ne $s.vpn_ready -or
        $s.intent.applied -ne $false -or $null -eq $s.network -or $s.network.revision -ne $s.intent.revision -or
        $s.network.doh_verified -ne $false -or $s.network.tun_verified -ne $false) {
        throw 'Missing SCM observations or unexpected authorization.'
    }
    $s.network | ConvertTo-Json -Compress
}
Confirm-GuardLab
$result
