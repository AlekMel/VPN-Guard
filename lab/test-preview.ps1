# SPDX-License-Identifier: GPL-3.0-only
# Requires the host-side plan described in NETWORK.md. Never installs the service.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][hashtable]$Plan,
    [Parameter(Mandatory)][pscredential]$GuestCredential,
    [Parameter(Mandatory)][string]$PackageDirectory
)
$ErrorActionPreference='Stop'
if ($Plan.ContainsKey('GuestCredential') -or $Plan.ContainsKey('CliSha256')) {throw 'Use topology parameters only.'}
& "$PSScriptRoot/check-network.ps1" @Plan
$vm=Get-VM -Id $Plan.VmId
$credential=$GuestCredential

$session=New-PSSession -VMId $vm.Id -Credential $credential
try {
 $folder=Invoke-Command -Session $session -ScriptBlock {
    $dir=Join-Path ([IO.Path]::GetTempPath()) ('vg-preview-'+[guid]::NewGuid().ToString('N'))
    (New-Item -ItemType Directory -Path $dir -ErrorAction Stop).FullName
 }
 try {
    $files=@('guard-service.exe','guard-cli.exe')
    foreach($name in $files){
      $file=Get-Item -LiteralPath (Join-Path $PackageDirectory $name)
      Copy-Item -LiteralPath $file.FullName -ToSession $session -Destination $folder
      $hash=Invoke-Command -Session $session -ArgumentList $folder,$name -ScriptBlock {param($dir,$name) (Get-FileHash -LiteralPath (Join-Path $dir $name)).Hash}
      if($hash -ne (Get-FileHash $file.FullName).Hash){throw 'Digest mismatch'}
    }
    Invoke-Command -Session $session -ArgumentList $folder -ScriptBlock {
      param($dir)
      $ErrorActionPreference='Stop'
      $cli=Join-Path $dir 'guard-cli.exe'
      $app=Join-Path $dir 'guard-service.exe'
      $env:LOCALAPPDATA=$dir
      $cfg=[Diagnostics.ProcessStartInfo]::new()
      $cfg.FileName=$app
      $cfg.Arguments='--managed "'+$dir+'"'
      $cfg.UseShellExecute=$false
      $cfg.RedirectStandardInput=$true
      $cfg.RedirectStandardOutput=$true
      $cfg.CreateNoWindow=$true
      function Start-GuardTest {
        $p=[Diagnostics.Process]::Start($cfg)
        $line=$p.StandardOutput.ReadLine()
        if($line -ne "VPN Guard preview PID $($p.Id)"){$p.StandardInput.Close();throw 'Launch failed'}
        $p
      }
      function Get-GuardTestSnapshot([int]$rev,[int]$count) {
        $raw=& $cli --console $child.Id status
        $status=$raw|ConvertFrom-Json
        if($LASTEXITCODE -ne 6 -or $status.intent.revision -ne $rev -or $status.intent.rules -ne $count -or
          $status.network.revision -ne $rev -or $status.protection_verified -ne $false -or $status.network.tun_verified -ne $false -or $status.network.doh_verified -ne $false -or $status.intent.applied -ne $false){
           throw "Invalid state code $LASTEXITCODE for revision $rev"
        }
        "revision=$rev count=$count verified=false IPv4=$($status.network.ipv4) IPv6=$($status.network.ipv6) YandexPolicy=$($status.network.yandex_machine_policy) wfp_deny=$($status.observations.lab_deny_objects) wfp_error=$($status.observations.lab_deny_error)"
      }
      function Invoke-GuardTest([string]$cmd,[int]$rev,[int]$code){
        $ErrorActionPreference='Continue'
        $null=& $cli --console $child.Id $cmd $rev 2>&1
        if($LASTEXITCODE -ne $code){throw "$cmd exit $LASTEXITCODE expected $code"}
        "$cmd exit=$code"
      }
      $child=Start-GuardTest
      try {
        Get-GuardTestSnapshot 0 0
        $pipe=[IO.Pipes.NamedPipeClientStream]::new('.', "VpnGuard.Preview.v1.$($child.Id)",[IO.Pipes.PipeDirection]::InOut,[IO.Pipes.PipeOptions]::None,[Security.Principal.TokenImpersonationLevel]::Identification)
        try {
          $pipe.Connect(3000)
          [byte[]]$frame=New-Object byte[] 115
          [Text.Encoding]::ASCII.GetBytes('VGI1').CopyTo($frame,0)
          $frame[4]=2;$frame[32]=1;$frame[34]=1;$frame[66]=2;$frame[98]=3;$frame[114]=3
          $pipe.Write($frame,0,$frame.Length)
          [byte[]]$response=New-Object byte[] 18
          $n=$pipe.Read($response,0,18)
          if($n -ne 18 -or $response[4] -ne 0){throw "Save failed code $($response[4])"}
        } finally {$pipe.Dispose()}
        Get-GuardTestSnapshot 1 1
        Invoke-GuardTest apply 1 6
        Invoke-GuardTest lab-deny-check 1 3
        Invoke-GuardTest revoke 0 4
        Invoke-GuardTest revoke 1 0
        Get-GuardTestSnapshot 2 0
        Invoke-GuardTest restore 2 0
        Get-GuardTestSnapshot 3 1
      } finally {$child.StandardInput.Close();if(!$child.WaitForExit(5000)){throw 'Child stop timed out'}}
      $child=Start-GuardTest
      try {Get-GuardTestSnapshot 3 1; 'Restart verified'}finally {$child.StandardInput.Close();if(!$child.WaitForExit(5000)){throw 'Child stop timed out'}}
    }
 }finally {
    Invoke-Command -Session $session -ArgumentList $folder -ScriptBlock {
      param($dir)
      $full=[IO.Path]::GetFullPath($dir)
      if([IO.Path]::GetDirectoryName($full) -ne [IO.Path]::GetTempPath().TrimEnd('\') -or [IO.Path]::GetFileName($full) -notmatch '^vg-preview-[a-f0-9]{32}$'){throw 'Unexpected directory'}
      foreach($file in 'guard-service.exe','guard-cli.exe','journal.vg','service.lock'){
        $path=Join-Path $full $file
        if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -ErrorAction Stop}
      }
      [IO.Directory]::Delete($full,$false)
      'Guest temporary directory removed'
    }
 }
} finally {Remove-PSSession $session}

& "$PSScriptRoot/check-network.ps1" @Plan
