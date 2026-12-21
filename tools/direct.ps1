# SPDX-License-Identifier: GPL-3.0-only
# Dot-source in a clean, trusted PowerShell session. Loading this file performs no actions.
function Assert-DirectVM([string]$Name, [guid]$Id, [string]$DiskPath, [guid]$DiskId) {
    $ErrorActionPreference = 'Stop'
    if ($Name -notmatch '\A[A-Za-z0-9_-]+\z' -or $Id -eq [guid]::Empty -or
        $DiskId -eq [guid]::Empty -or $DiskPath -notmatch '\A[A-Z]:\\.+\.vhdx\z') {
        throw 'Missing target identity'
    }
    $machines = @(Get-VM -Id $Id -ErrorAction Stop)
    if ($machines.Count -ne 1 -or $machines[0].Id -ne $Id -or $machines[0].Name -cne $Name -or
        $machines[0].State -ne 'Running' -or $machines[0].Generation -ne 2) { throw 'Wrong VM' }
    $machine = $machines[0]
    $disks = @(Get-VMHardDiskDrive -VM $machine -ErrorAction Stop)
    if ($disks.Count -ne 1 -or $disks[0].VMId -ne $Id -or
        $null -ne $disks[0].DiskNumber -or $disks[0].Path -ne $DiskPath) { throw 'Wrong disk' }
    $image = Get-VHD -Path $DiskPath -ErrorAction Stop
    if ($image.Path -ne $DiskPath -or $image.DiskIdentifier -ne $DiskId -or
        !$image.Attached -or $image.Size -ne 160GB -or $image.VhdType -ne 'Dynamic' -or
        $image.ParentPath) { throw 'Wrong VHDX' }
    if ((Get-VMFirmware -VM $machine -ErrorAction Stop).SecureBoot -ne 'On' -or
        !(Get-VMSecurity -VM $machine -ErrorAction Stop).TpmEnabled) { throw 'VM security' }
    $adapters = @(Get-VMNetworkAdapter -VM $machine -ErrorAction Stop)
    if ($adapters.Count -ne 0) { throw 'VM adapter present' }
}

function Assert-DirectReport([string]$Line, [bool]$Build) {
    $expected = if ($Build) { 'BUILT helper=[A-F0-9]{64} driver=[A-F0-9]{64}' }
                else { 'CHECKED stage=92 graph=44' }
    if ($Line -cnotmatch ('\A' + $expected + '\z')) { throw 'Invalid guest report' }
}

function Assert-DirectFile([string]$Path) {
    if ($Path -notmatch '\A[A-Z]:\\' -or
        [IO.DriveInfo]::new($Path.Substring(0,3)).DriveType -ne 'Fixed') { throw 'Local files only' }
    $item = [IO.FileInfo]::new($Path)
    if (!$item.Exists) { throw 'File missing' }
    $flags = [IO.FileAttributes]'ReparsePoint,Offline'
    if ($item.Attributes -band $flags) { throw 'Unsafe file' }
    for ($dir=$item.Directory; $null -ne $dir; $dir=$dir.Parent) {
        if ($dir.Attributes -band $flags) { throw 'Unsafe directory' }
    }
}

function New-DirectArchive([string]$Media, [string]$InventorySha256, [string]$Archive) {
    $ErrorActionPreference = 'Stop'
    # Inventory is next to media, never inside it. Trust the independently recorded digest.
    $inventory = [IO.Path]::Combine($Media, 'SHA256SUMS.txt')
    Assert-DirectFile $inventory
    $bytes = [IO.File]::ReadAllBytes($inventory)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','') }
    finally { $hash.Dispose() }
    if ($actual -ne $InventorySha256) { throw 'Inventory digest' }
    $files = @{}
    $pins = @{}
    foreach ($line in [Text.Encoding]::UTF8.GetString($bytes).Split([char]10)) {
        if (!$line) { continue }
        if ($line -cnotmatch '\A([0-9a-f]{64})  ([a-zA-Z0-9_./-]+)\r?\z') { throw 'Invalid inventory' }
        $digest, $name = $Matches[1], $Matches[2]
        if ($name -cnotmatch '^(cargo/(git/db|registry/(index|cache))|third_party/portmaster)/') { continue }
        if ($name -match '(^|/)(\.{0,2}|[^/]*\.)(/|$)' -or $files.ContainsKey($name)) {
            throw 'Unsafe entry'
        }
        $files[$name] = [IO.Path]::Combine($Media, 'media', $name)
        $pins[$name] = $digest
    }
    if ($files.Count -ne 162 -or @($files.Keys -clike 'cargo/*').Count -ne 70) {
        throw 'Incomplete inventory'
    }
    foreach ($name in 'LICENSE','third-party.lock.json','tools/stage.py','tools/test_stage.py',
             'tools/check.py','tools/driver_metadata.py','tools/test_driver_metadata.py') {
        $files[$name] = [IO.Path]::Combine((Split-Path $PSScriptRoot), $name)
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open($Archive, 'Create')
    $complete = $false
    try {
        foreach ($name in $files.Keys) {
            $path = $files[$name]
            Assert-DirectFile $path
            $stream = [IO.File]::OpenRead($path)
            try {
                if ($pins.ContainsKey($name) -and
                    (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $pins[$name]) {
                    throw 'Transfer input digest'
                }
                $stream.Position = 0
                $out = $zip.CreateEntry($name, 'NoCompression').Open()
                try { $stream.CopyTo($out) } finally { $out.Dispose() }
            } finally { $stream.Dispose() }
        }
        $complete = $true
    } finally {
        $zip.Dispose()
        if (!$complete) { [IO.File]::Delete($Archive) }
    }
    (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash
}

function Invoke-DirectProbe($Session, [hashtable]$Target, [string]$Folder) {
    $ErrorActionPreference = 'Stop'
    if (!$Session -or $Session.VMId -ne $Target.Id -or $Session.State -ne 'Opened') {
        throw 'Wrong probe session'
    }
    # The guest computes the digest without being sent the expected value.
    $path = Join-Path ([IO.Path]::GetTempPath()) ('vg-' + [guid]::NewGuid().ToString('N') + '.txt')
    $file = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
    try {
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes([guid]::NewGuid().ToString('N'))
            $file.Write($bytes, 0, $bytes.Length)
        } finally { $file.Dispose() }
        $pin = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        Assert-DirectVM @Target
        Copy-Item -LiteralPath $path -Destination "$Folder\probe.txt" -ToSession $Session -ErrorAction Stop
        Assert-DirectVM @Target
        $reply = @(Invoke-Command -Session $Session -ArgumentList @($Folder) -ScriptBlock {
            param($Base)
            $file = Join-Path $Base 'probe.txt'
            $item = Get-Item -LiteralPath $file -ErrorAction Stop
            if ($item.PSIsContainer -or $item.Length -ne 32 -or
                ($item.Attributes -band [IO.FileAttributes]'ReparsePoint,Offline')) { throw 'Invalid probe file' }
            (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
        } -ErrorAction Stop)
        if ($reply.Count -ne 1 -or $reply[0] -isnot [string] -or $reply[0] -cne $pin) {
            throw 'Unexpected probe digest'
        }
        Assert-DirectVM @Target
        # A digest reply alone does not test the guest-to-host file transport.
        $temp = Join-Path ([IO.Path]::GetTempPath()) ('vg-return-' + [guid]::NewGuid().ToString('N'))
        $returned = Join-Path $temp 'probe.txt'
        [void](New-Item -Path $temp -ItemType Directory -ErrorAction Stop)
        try {
            Copy-Item -LiteralPath "$Folder\probe.txt" -Destination $returned -FromSession $Session -ErrorAction Stop
            Assert-DirectVM @Target
            Assert-DirectFile $returned
            if ([IO.FileInfo]::new($returned).Length -ne $bytes.Length -or
                (Get-FileHash -LiteralPath $returned -Algorithm SHA256).Hash -cne $pin) {
                throw 'Return transfer mismatch'
            }
        } finally {
            [IO.File]::Delete($returned)
            [IO.Directory]::Delete($temp)
        }
        "PROBED roundtrip=32 sha256=$pin"
    } finally { [IO.File]::Delete($path) }
}

function Invoke-GuardDirect {
    [CmdletBinding(DefaultParameterSetName='Bundle')]
    param(
        [Parameter(Mandatory)][hashtable]$Target,
        [Parameter(Mandatory, ParameterSetName='Probe')][switch]$ProbeOnly,
        [Parameter(Mandatory, ParameterSetName='Bundle')][string]$Media,
        [Parameter(Mandatory, ParameterSetName='Bundle')][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$InventorySha256,
        [Parameter(ParameterSetName='Bundle')][switch]$ReviewedBuild
    )
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    $phase = 'target'
    $session = $null
    $nonce = [guid]::NewGuid().ToString('N')
    $archive = Join-Path ([IO.Path]::GetTempPath()) "vg-$nonce.zip"
    $created = $false
    try {
        Assert-DirectVM @Target
        $phase = 'access'
        $credential = Get-Credential -Message 'Enter guest credentials locally for PowerShell Direct'
        if (!$credential) { throw 'Cancelled' }
        Assert-DirectVM @Target
        $session = New-PSSession -VMId $Target.Id -Credential $credential -ErrorAction Stop
        $credential = $null
        if ($session.VMId -ne $Target.Id -or $session.State -ne 'Opened') { throw 'Wrong session' }
        $phase = 'identity'
        Assert-DirectVM @Target
        $facts = @(Invoke-Command -Session $session -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            $state = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State'
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $sid = $identity.User
            $account = Get-LocalUser -SID $sid -ErrorAction Stop
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            # A filtered admin token alone does not establish a standard account.
            $adminSid = [Security.Principal.SecurityIdentifier]::new(
                [Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
            $admins = @(Get-LocalGroupMember -SID $adminSid -ErrorAction Stop)
            if (!$admins.Count) { throw 'No local administrator inventory' }
            $direct = @($admins | Where-Object { $_.SID -eq $sid })
            [pscustomobject]@{
                Ready = $state.ImageState -eq 'IMAGE_STATE_COMPLETE' -and
                    (Test-Path -LiteralPath $env:USERPROFILE -PathType Container)
                Local = $account.SID -eq $sid -and $account.PrincipalSource -eq 'Local' -and
                    $account.Enabled -and $sid.Value -notmatch '-50[0-4]$'
                Member = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::User)
                Admin = $direct.Count -gt 0 -or
                    $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            }
        } -ErrorAction Stop)
        if ($facts.Count -ne 1) { throw 'Invalid identity response' }
        foreach ($field in 'Ready','Local','Member','Admin') {
            $value = $facts[0].$field
            if ($value -isnot [bool] -or $value -ne ($field -ne 'Admin')) { throw 'Wrong account' }
        }
        $phase = 'profile'
        Assert-DirectVM @Target
        $folder = Invoke-Command -Session $session -ArgumentList @($nonce) -ScriptBlock {
            param($Token)
            $ErrorActionPreference = 'Stop'
            $dir = Join-Path $env:TEMP "vg-$Token"
            (New-Item -ItemType Directory -Path $dir -ErrorAction Stop).FullName
        } -ErrorAction Stop
        if ($folder -isnot [string] -or $folder -notmatch ("\A[A-Z]:\\[^:]+\\vg-" + $nonce + '\z')) {
            throw 'Unexpected guest directory'
        }
        $phase = 'probe'
        $proof = Invoke-DirectProbe $session $Target $folder
        if ($PSCmdlet.ParameterSetName -eq 'Probe') {
            $result = @($proof)
        } else {
            $phase = 'package'
            $digest = New-DirectArchive $Media $InventorySha256 $archive
            $created = $true
            $phase = 'copy'
            Assert-DirectVM @Target
            Copy-Item -LiteralPath $archive -Destination "$folder\inputs.zip" -ToSession $session -ErrorAction Stop
            $phase = 'guest'
            Assert-DirectVM @Target
            $result = @(Invoke-Command -Session $session -ArgumentList $folder,$digest,([bool]$ReviewedBuild) -ScriptBlock {
                param($Base, $Digest, $Build)
                $ErrorActionPreference = 'Stop'
                $archive = Join-Path $Base 'inputs.zip'
                if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $Digest) { throw 'Digest' }
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                $root = Join-Path $Base 'inputs'
                [IO.Compression.ZipFile]::ExtractToDirectory($archive, $root)
                $env:CARGO_HOME = Join-Path $root 'cargo'
                $env:CARGO_NET_OFFLINE = 'true'
                $env:PYTHONDONTWRITEBYTECODE = '1'
                if ($env:CARGO_TARGET_DIR -or $env:RUSTFLAGS -or $env:CARGO_ENCODED_RUSTFLAGS -or
                    $env:RUSTC_WRAPPER -or $env:RUSTC_WORKSPACE_WRAPPER) { throw 'Overrides' }
                function Invoke-Step([string]$Label, [string]$Exe, [string]$Arguments) {
                    $tool = Get-Command $Exe -CommandType Application -ErrorAction Stop
                    $options = @{
                        FilePath=$tool.Source; ArgumentList=$Arguments; WorkingDirectory=$PWD.Path
                        RedirectStandardOutput="$Base\$Label.out"; RedirectStandardError="$Base\$Label.err"
                    }
                    $proc = Start-Process @options -Wait -PassThru -WindowStyle Hidden
                    if ($proc.ExitCode -ne 0) { throw "step=$Label rc=$($proc.ExitCode)" }
                }
                Set-Location -LiteralPath $root
                Invoke-Step stage py.exe '-3 -E -s -B tools/stage.py --verify --check-parents third_party/portmaster'
                Invoke-Step tests py.exe '-3 -E -s -B tools/test_stage.py'
                Invoke-Step graphTests py.exe '-3 -E -s -B tools/test_driver_metadata.py'
                Set-Location -LiteralPath "$root\third_party\portmaster\windows_kext\driver"
                Invoke-Step graph cargo.exe 'metadata --format-version 1 --locked --offline'
                Invoke-Step verify py.exe '-3 -E -s -B ../../../../tools/driver_metadata.py Cargo.lock ../../../../../graph.out'
                if (!$Build) { return 'CHECKED stage=92 graph=44' }

                # Only in the confirmed guest, with pre-provisioned and reviewed build tools.
                $driver = $PWD.Path
                $lock = (Get-FileHash -LiteralPath 'Cargo.lock').Hash
                Invoke-Step rust rustc.exe '-Vv'
                Invoke-Step cargo cargo.exe '-V'
                Invoke-Step msbuild MSBuild.exe '-version'
                Get-Command dumpbin.exe -CommandType Application -ErrorAction Stop | Out-Null
                Set-Location ..
                Invoke-Step helper MSBuild.exe 'c_helper\c_helper.sln /m /t:Build /p:Platform=x64 /p:Configuration=Release'
                $helper = (Get-FileHash -LiteralPath 'c_helper\x64\c_helper.lib').Hash
                Invoke-Step helperSymbols dumpbin.exe '/symbols c_helper\x64\c_helper.lib'
                Set-Location -LiteralPath $driver
                Invoke-Step driver cargo.exe 'build --locked --offline --release --target x86_64-pc-windows-msvc'
                $lib = 'target\x86_64-pc-windows-msvc\release\driver.lib'
                $hash = (Get-FileHash -LiteralPath $lib).Hash
                Invoke-Step driverSymbols dumpbin.exe "/symbols $lib"
                if ((Get-FileHash -LiteralPath 'Cargo.lock').Hash -ne $lock -or
                    (Get-FileHash -LiteralPath '..\c_helper\x64\c_helper.lib').Hash -ne $helper) {
                    throw 'Build inputs changed'
                }
                "BUILT helper=$helper driver=$hash"
            } -ErrorAction Stop)
            if ($result.Count -ne 1 -or $result[0] -isnot [string]) { throw 'Unexpected output' }
            Assert-DirectReport $result[0] ([bool]$ReviewedBuild)
        }
    } catch {
        $detail = $_.Exception.Message
        if ($phase -eq 'guest' -and $detail -cmatch '\Astep=(stage|tests|graphTests|graph|verify|rust|cargo|msbuild|helper|helperSymbols|driver|driverSymbols) rc=-?[0-9]{1,10}\z') {
            throw "Direct failed at $phase $detail"
        }
        throw "Direct failed at $phase"
    } finally {
        try {
            if ($session) { Remove-PSSession -Session $session -ErrorAction Stop }
        } finally {
            if ($created -and [IO.File]::Exists($archive)) { [IO.File]::Delete($archive) }
            Assert-DirectVM @Target
        }
    }
    $result[0]
}
