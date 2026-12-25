# SPDX-License-Identifier: GPL-3.0-only
# Isolated Windows guest only, after the operator has verified rollback and Private.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(1,65533)][int]$Base,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ProbeSha256,
    [string]$Control = 'C:\VG73\lab96.exe',
    [string]$Target,
    [switch]$Calibrate,
    [switch]$Run,
    [switch]$RecordCalibration,
    [string]$Token
)
$ErrorActionPreference = 'Stop'
$tagged = $PSBoundParameters.ContainsKey('Token')
if ($tagged -and ($Token -cnotmatch '\A[0-9a-f]{32}\z' -or $Token -ceq ('0' * 32))) {
    throw 'Invalid run token'
}
if ($RecordCalibration -and (!$tagged -or !$Calibrate -or !$Run -or $Target)) {
    throw 'Recording requires a tagged calibration only'
}
$SeriesPath = "C:\VG73\series-$Token.log"
if ([IO.File]::ReadAllText('C:\VG73\isolated94.txt').Trim() -cne 'VG94-PRIVATE-RESTORED') {
    throw 'Missing Private lab interlock'
}
if ($Calibrate) { $Target = $Control } elseif (!$Target -or $Target -eq $Control) { throw "Supply the protected test EXE or use -Calibrate" }
foreach ($path in @($Control, $Target)) {
    if ($path -notmatch '^C:\\(?:VG73|Program Files\\VG945c)\\[A-Za-z0-9_-]+\.exe$' -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $ProbeSha256) {
        throw 'Expected a verified local copy of tun-lab'
    }
}
if ((Get-FileHash -LiteralPath 'C:\VG73\wintun.dll' -Algorithm SHA256).Hash -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce') {
    throw 'Wintun differs from the verified VG94 fixture'
}
function Test-PrivateGuest {
    $routes = @(Get-NetRoute -PolicyStore ActiveStore)
    if (!$routes.Count -or ($routes | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' })) {
        throw 'Missing routes or a default route present'
    }
    $links = @(Get-NetIPAddress -InterfaceAlias 'VG94' -AddressState Preferred)
    foreach ($ip in '192.0.2.5','fd94::1') {
        if ($ip -notin $links.IPAddress) { throw "Missing VG94 address $ip" }
    }
    foreach ($prefix in '192.0.2.0/29','fd94::/126') {
        if (!($routes | Where-Object { $_.InterfaceAlias -eq 'VG94' -and $_.DestinationPrefix -eq $prefix })) {
            throw "Missing VG94 route $prefix"
        }
    }
    if ($links.IPAddress -contains '192.0.2.1') { throw 'Conflicting route probe address' }
}
Test-PrivateGuest
& $Control ready
if ($LASTEXITCODE -ne 0) { throw 'Both binds required' }
if (!$Run) { Write-Output 'READY only. No probes sent. Isolation unverified.'; return }
$writer = $null
$stream = $null
try {
    if ($RecordCalibration) {
        $stream = [IO.File]::Open($SeriesPath, 'CreateNew', 'Write', 'None')
        $writer = [IO.StreamWriter]::new($stream, [Text.Encoding]::ASCII)
        $writer.NewLine = [char]10
        $writer.AutoFlush = $true
        $invalid = $false
    }
    $codes = @()
    foreach ($exe in @($Control,$Target,$Control)) {
        Test-PrivateGuest
        $phase = $Base + $codes.Count
        Write-Output "PROBE $phase $exe"
        if ($RecordCalibration) {
            $lines = @(& $exe --run $Token probe $phase)
            $codes += $LASTEXITCODE
            Write-Output $lines
            $expected = @("RUN token=$Token",
                "id=$phase 192.0.2.2 port=53: Ok(true)",
                "id=$phase 192.0.2.2 port=49174: Ok(true)",
                "id=$phase fd94::2 port=53: Ok(true)",
                "id=$phase fd94::2 port=49174: Ok(true)",
                "MATCH 4/4")
            $match = 'INVALID'
            if ($lines.Count -eq 6 -and [string]::Equals(($lines -join "`n"), ($expected -join "`n"), [StringComparison]::Ordinal)) {
                $match = '4/4'
            } else {
                $invalid = $true
            }
            $writer.WriteLine("VG94 token=$Token base=$Base id=$phase exit=$($codes[-1]) match=$match")
            continue
        }
        if ($tagged) { & $exe --run $Token probe $phase } else { & $exe probe $phase }
        $codes += $LASTEXITCODE
    }
    if ($tagged) { Write-Output "SERIES token=$Token base=$Base hold=UNCHECKED" }
    Write-Output "VG94 exit codes $($codes -join ',') isolation=UNVERIFIED"
    if ($codes[0] -ne 0 -or $codes[2] -ne 0) { throw 'NO_CONTROL' }
    if ($codes[1] -ne 0) { throw 'Incomplete target. Compare observer RX.' }
    if ($RecordCalibration) {
        if ($invalid -or $codes.Count -ne 3) { throw 'Incomplete calibration' }
        $writer.WriteLine("COMPLETE token=$Token base=$Base")
    }
} finally {
    if ($writer) { $writer.Dispose() }
    if ($stream) { $stream.Dispose() }
}
