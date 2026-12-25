# SPDX-License-Identifier: GPL-3.0-only
# Only in an offline, restored Hyper-V disposable guest. No networking setup.
[CmdletBinding()]
param([guid]$ExpectedId,[guid]$RestoredCheckpoint,[string]$ToolHash,
      [ValidateRange(1,20)][int]$Cycles=5,[switch]$SelfTest)
$ErrorActionPreference='Stop'
function Assert-OfflineGuest($Actual,$Expected,$Point,$Admin,$Secure,$Virtual,$Rollback,$Count) {
    if($Expected -eq [guid]::Empty -or $Point -eq [guid]::Empty -or $Actual -ne $Expected -or
       !$Admin -or !$Secure -or !$Virtual -or !$Rollback -or $Count -ne 0) {throw 'Guest preflight failed'}
}
function Assert-Cycle($ExitCode,$Output,$Remaining) {
    if($ExitCode -ne 0 -or $Output.Trim() -cnotmatch '^SESSION_STARTED\r?\nADAPTER_CLOSED success=true$' -or
       $Remaining -ne 0){throw 'Stop on first incomplete cycle'}
}
if($SelfTest){
    $id=[guid]::NewGuid()
    $good=@($id,$id,[guid]::NewGuid(),$true,$true,$true,$true,0)
    Assert-OfflineGuest @good
    foreach($i in 0..7){
        $argsBad=$good.Clone()
        $argsBad[$i]=if($i -lt 3){[guid]::Empty}elseif($i -eq 7){1}else{$false}
        $failed=$false
        try{Assert-OfflineGuest @argsBad}catch{$failed=$true}
        if(!$failed){throw "preflight accepted $i"}
    }
    $ok="SESSION_STARTED" + [Environment]::NewLine + "ADAPTER_CLOSED success=true"
    Assert-Cycle 0 $ok 0
    foreach($bad in @(@(5,$ok,0),@(0,'CLOSING',0),@(0,$ok,1),@(0,($ok+$ok),0))){
        $failed=$false
        try{Assert-Cycle @bad}catch{$failed=$true}
        if(!$failed){throw 'invalid cycle accepted'}
    }
    'Preflight + cycle model OK'
    return
}
$root='C:\VG73'
$exe=Join-Path $root 'tun-lab.exe'
$dll=Join-Path $root 'wintun.dll'
if($PSScriptRoot -ine $root -or $ToolHash -notmatch '^[0-9a-f]{64}$'){throw 'Guest location and independent tool hash required'}
foreach($path in $root,$exe,$dll){
    if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
}
function Get-WintunCount {
    $items=@(Get-CimInstance Win32_PnPEntity | Where-Object {$_.Present -and ($_.Service -eq 'wintun' -or $_.PNPDeviceID -like 'SWD\WINTUN\*')})
    foreach($item in $items){Write-Host "Wintun PnP code=$($item.ConfigManagerErrorCode)"}
    return $items.Count
}
function Assert-Ready {
    $actual=[guid](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineId
    $virtual=(Get-CimInstance Win32_ComputerSystem).Model -eq 'Virtual Machine'
    $admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $adapters=@(Get-CimInstance Win32_NetworkAdapter|Where-Object {$_.PNPDeviceID -match '^(VMBUS|PCI)\\' -or $_.NetEnabled -or $_.NetConnectionID -eq 'VG94'}).Count
    $rollback=((Get-Content "$root\offline-rollback.txt" -Raw).Trim() -ceq "$ExpectedId/$RestoredCheckpoint") -and
              ((Get-Content "$root\before.txt" -Raw).Trim() -ceq 'verified-after-restore') -and
              ((Get-Content "$root\isolated94.txt" -Raw).Trim() -ceq 'VG94-PRIVATE-RESTORED')
    Assert-OfflineGuest $actual $ExpectedId $RestoredCheckpoint $admin (Confirm-SecureBootUEFI) $virtual $rollback $adapters
    if((Get-WintunCount) -ne 0){throw 'Preexisting Wintun'}
    if((Get-FileHash $exe).Hash -ne $ToolHash -or (Get-FileHash $dll).Hash -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce' -or
       (Get-AuthenticodeSignature $dll).Status -ne 'Valid'){throw 'Unverified binaries'}
}
for($i=1;$i -le $Cycles;$i++){
    Assert-Ready
    Write-Output "cycle=$i elevated=true initial_present=0 start=$([DateTime]::UtcNow.ToString('o'))"
    $info=[Diagnostics.ProcessStartInfo]::new($exe,'cycle')
    $info.UseShellExecute=$false
    $info.RedirectStandardOutput=$true
    $info.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($info)
    try{
        $out=$p.StandardOutput.ReadToEndAsync()
        $err=$p.StandardError.ReadToEndAsync()
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $seen=$false
        while(!$p.WaitForExit(200)){
            if($timer.Elapsed.TotalSeconds -gt 60){throw 'Timeout. Restore the offline checkpoint before further tests.'}
            if((Get-WintunCount) -gt 0){$seen=$true}
        }
        Write-Output "pnp_seen=$seen elapsed_ms=$($timer.ElapsedMilliseconds)"
        $code=$p.ExitCode
        $text=$out.Result
        Write-Output $text.Trim()
        Write-Output $err.Result.Trim()
    }finally{$p.Dispose()}
    $wait=[Diagnostics.Stopwatch]::StartNew()
    $present=Get-WintunCount
    while($code -eq 0 -and $present -and $wait.Elapsed.TotalSeconds -lt 15){
        Start-Sleep -Milliseconds 250
        $present=Get-WintunCount
    }
    Write-Output "exit=$code remaining=$present removal_check_ms=$($wait.ElapsedMilliseconds)"
    Assert-Cycle $code $text $present
}
