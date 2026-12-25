# SPDX-License-Identifier: GPL-3.0-only
# Run only in a disposable Hyper-V guest, after a verified offline rollback.
[CmdletBinding()]
param([string]$Bundle,[guid]$ExpectedId,[guid]$RestoredCheckpoint,[switch]$SelfTest)
$ErrorActionPreference='Stop'
function Assert-GuestReady($Expected,$Actual,$Point,$Secure,$Adapters,$Admin,$HyperV,$Restored){
    if($Expected -eq [guid]::Empty -or $Expected -ne $Actual -or $Point -eq [guid]::Empty -or
       !$Secure -or $Adapters -ne 0 -or !$Admin -or !$HyperV -or !$Restored){throw 'Isolation or recovery not verified'}
}
function Assert-Review($Review,[bool]$Blocked){
    if($Review.vpn_permit -isnot [bool] -or $Review.vpn_permit -or ($Review.image_matches -isnot [bool]) -or !$Review.image_matches -or
       $Review.wfp_block -isnot [bool] -or $Review.wfp_block -ne $Blocked -or
       $Review.network.vpn_rules -ne 1 -or $Review.network.revision -ne 1){throw 'Unexpected readback'}
}
function Assert-Condition($Value,[string]$Message){if(!$Value){throw $Message}}
function Invoke-GuardCLI([string]$Op,[int]$ExitCode){
    $json=& $cli $Op 1 $app
    if($LASTEXITCODE -ne $ExitCode){throw "$Op failed $LASTEXITCODE"}
    if($Op -eq 'vpn-review'){return ($json|ConvertFrom-Json)}
}
function Test-Inventory([bool]$Expected){
    if($Expected){Invoke-GuardCLI 'vpn-lock-check' 0}
    else{Invoke-GuardCLI 'vpn-lock-empty' 0}
    Assert-Review (Invoke-GuardCLI 'vpn-review' 6) $Expected
}
function Test-Installed {
    $s=Get-CimInstance Win32_Service -Filter "Name='VpnGuardService'"
    Assert-Condition ($s.State -eq 'Running' -and $s.StartName -eq 'LocalSystem' -and $s.ProcessId -gt 0 -and
        $s.PathName -eq ('"'+$installed+'" --block-only')) 'SCM configuration'
    Assert-Condition ((Get-ItemProperty $key).ServiceSidType -eq 1) 'Service SID'
    Assert-Condition ((Get-FileHash $installed).Hash -eq (Get-FileHash $exe).Hash) 'Binary mismatch'
    return $s.ProcessId
}
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Threading;
using System.Runtime.InteropServices;
public static class BfeUI {
  delegate bool EnumFn(IntPtr h,IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumFn f,IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p,EnumFn f,IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder b,int n);
  [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll")] static extern IntPtr GetDlgItem(IntPtr h,int id);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern bool PostMessage(IntPtr h,uint m,int w,int l);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h,uint m,int w,string s,uint flags,uint timeout,out IntPtr result);
  public static int Pid;
  static bool Owned(IntPtr h) {uint p;GetWindowThreadProcessId(h,out p);return p==Pid && IsWindowVisible(h);}
  static string Kind(IntPtr h){var b=new StringBuilder(128);GetClassName(h,b,128);return b.ToString();}
  static IntPtr Find(string name){
    IntPtr result=IntPtr.Zero;
    EnumWindows(delegate(IntPtr h,IntPtr l){if(Owned(h)&&Kind(h)==name){result=h;return false;}return true;},IntPtr.Zero);
    return result;
  }
  static IntPtr Wait(string name){
    for(int i=0;i<300;i++){var h=Find(name);if(h!=IntPtr.Zero)return h;Thread.Sleep(100);}
    throw new Exception("Timeout "+name);
  }
  public static void Click(int x,int y){
    var h=Wait("VpnGuardDashboard");int pos=x|(y<<16);
    if(!PostMessage(h,513,1,pos)||!PostMessage(h,514,0,pos))throw new Exception("Click failed");
    Thread.Sleep(500);
  }
  public static void Dialog(int button,string file){
    var h=Wait("#32770");
    if(!String.IsNullOrEmpty(file)){
      IntPtr edit=IntPtr.Zero,rc;
      for(int i=0;i<50 && edit==IntPtr.Zero;i++){
        EnumChildWindows(h,delegate(IntPtr e,IntPtr l){
          int id=GetDlgCtrlID(e);
          if(Owned(e)&&Kind(e)=="Edit"&&(id==0x47c||id==0x480))edit=e;
          return true;},IntPtr.Zero);Thread.Sleep(100);
      }
      if(edit==IntPtr.Zero||SendMessageTimeout(edit,12,0,file,2,3000,out rc)==IntPtr.Zero)throw new Exception("EXE picker");
    }
    var item=GetDlgItem(h,button);
    if(!Owned(item)||!PostMessage(item,245,0,0))throw new Exception("Unexpected dialog "+button);
    for(int i=0;i<300;i++){if(Find("#32770")!=h){Thread.Sleep(350);return;}Thread.Sleep(100);}
    throw new Exception("Stuck dialog");
  }
}
"@
if($SelfTest){
    $id=[guid]::NewGuid()
    $point=[guid]::NewGuid()
    $valid=@($id,$id,$point,$true,0,$true,$true,$true)
    Assert-GuestReady @valid
    foreach($i in 0..7){
        $bad=$valid.Clone()
        if($i -le 2){$bad[$i]=[guid]::Empty}elseif($i -eq 4){$bad[$i]=1}else{$bad[$i]=$false}
        $failed=$false
        try{Assert-GuestReady @bad}catch{$failed=$true}
        Assert-Condition $failed "Preflight accepted $i"
    }
    $r=@{vpn_permit=$false;image_matches=$true;wfp_block=$true;network=@{vpn_rules=1;revision=1}}
    Assert-Review $r $true
    $r.image_matches='true'
    $failed=$false
    try{Assert-Review $r $true}catch{$failed=$true}
    Assert-Condition $failed 'Invalid image state accepted'
    $r.image_matches=$true
    foreach($badValue in @($null,$false,'true',1)){
        $r.wfp_block=$badValue
        $failed=$false
        try{Assert-Review $r $true}catch{$failed=$true}
        Assert-Condition $failed 'Invalid inventory accepted'
    }
    'Guest preflight and review self-test OK'
    return
}

$kvp=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
$actual=[guid]$kvp.VirtualMachineId
$hyper=(Get-CimInstance Win32_ComputerSystem).Model -eq 'Virtual Machine'
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$adapters=@(Get-CimInstance Win32_NetworkAdapter|Where-Object {$_.PNPDeviceID -match '^(VMBUS|PCI)\\' -or $_.NetEnabled}).Count
$proof=Join-Path $PSScriptRoot 'offline-rollback.txt'
$verified=((Get-Content -LiteralPath $proof -Raw).Trim() -ceq "$ExpectedId/$RestoredCheckpoint") -and ((Get-Content -LiteralPath (Join-Path $PSScriptRoot 'before.txt') -Raw).Trim() -ceq 'verified-after-restore')
Assert-GuestReady $ExpectedId $actual $RestoredCheckpoint (Confirm-SecureBootUEFI) $adapters $admin $hyper $verified
$exe=Join-Path $Bundle 'VPN Guard.exe'
$cli=Join-Path $Bundle 'guard-cli.exe'
$app='C:\Windows\System32\curl.exe'
$installed='C:\Program Files\VPN Guard Block\guard-service.exe'
$key='HKLM:\SYSTEM\CurrentControlSet\Services\VpnGuardService'
Assert-Condition ((Get-Service BFE).Status -eq 'Running') 'BFE stopped'
Assert-Condition (!(Test-Path $key) -and !(Test-Path (Split-Path $installed)) -and (Test-Path $app)) 'Guest not clean'
$manifest=Get-Content -LiteralPath (Join-Path $Bundle 'SHA256SUMS.txt') -Encoding UTF8
foreach($item in @($exe,$cli)){
    $entry=(Get-FileHash -LiteralPath $item).Hash+'  '+(Split-Path -Leaf $item)
    Assert-Condition ($manifest -contains $entry) 'Bundle mismatch'
}
function Show-Step([string]$Text){
    Write-Host $Text
    Add-Content -LiteralPath (Join-Path $PSScriptRoot 'result.txt') -Value $Text
}
function Invoke-Confirm([int]$X,[int]$Y){
    [BfeUI]::Click($X,$Y)
    [BfeUI]::Dialog(6,'')
    [BfeUI]::Dialog(1,'')
}
Show-Step 'ISOLATED + ROLLBACK'
$old=$env:LOCALAPPDATA
$env:LOCALAPPDATA=Join-Path $PSScriptRoot ('profile-'+[guid]::NewGuid())
try{$gui=Start-Process -FilePath $exe -PassThru}finally{$env:LOCALAPPDATA=$old}
[BfeUI]::Pid=$gui.Id
try {
    [BfeUI]::Click(73,459)
    [BfeUI]::Click(836,123)
    [BfeUI]::Dialog(1,'')
    Invoke-Confirm 340 210
    $first=Test-Installed
    Show-Step 'SCM + SID + EXE'
    [BfeUI]::Click(71,189)
    [BfeUI]::Click(840,143)
    [BfeUI]::Dialog(1,$app)
    [BfeUI]::Dialog(6,'')
    [BfeUI]::Click(73,459)
    [BfeUI]::Click(342,505)
    [BfeUI]::Dialog(6,'')
    Assert-Condition ((Get-ItemProperty $key).GuardIntentV1.Length -gt 0) 'No HKLM journal'
    Test-Inventory $false
    Show-Step 'HKLM + EMPTY'
    Invoke-GuardCLI 'vpn-lock-install' 0
    Test-Inventory $true
    Show-Step '4 FILTERS'
    Invoke-Confirm 560 210
    Assert-Condition ((Test-Installed) -ne $first) 'SCM process did not change'
    Test-Inventory $true
    Show-Step 'RESTART + 4 FILTERS'
    Invoke-GuardCLI 'vpn-lock-remove' 0
    Test-Inventory $false
    Show-Step 'REVOKE + EMPTY'
    Invoke-Confirm 757 210
    Assert-Condition (!(Test-Path $key) -and !(Test-Path (Split-Path $installed)) -and
        !(Get-CimInstance Win32_Service -Filter "Name='VpnGuardService'")) 'SCM or files remain'
    Show-Step 'UNINSTALLED'
} finally {
    if(!$gui.HasExited){[void]$gui.CloseMainWindow()}
}
