# Assemble a disposable CI test package; never publish a GitHub Release.
param(
    [Parameter(Mandatory = $true)]
    [string] $OutputDirectory
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'This package gate is limited to disposable hosted CI'
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    $head = (& git rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0 -or $head -notmatch '^[a-f0-9]{40}$' -or $head -ne $env:GITHUB_SHA) {
        throw 'Unexpected build checkout'
    }
    $tree = (& git rev-parse 'HEAD^{tree}').Trim()
    if ($LASTEXITCODE -ne 0 -or $tree -notmatch '^[a-f0-9]{40}$') { throw 'Missing source tree' }
    $dirty = @(& git status --porcelain --untracked-files=no)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) { throw 'Tracked checkout is dirty' }

    $target = 'x86_64-pc-windows-msvc'
    cargo build --locked --release --target $target -p trivzor
    if ($LASTEXITCODE -ne 0) { throw 'Release-mode build failed' }
    $guiTarget = Join-Path $env:RUNNER_TEMP 'trivzor-gui-target'
    cargo clippy --locked --target $target -p trivzor --features gui-subsystem --target-dir $guiTarget -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'GUI feature Clippy failed' }
    cargo build --locked --release --target $target -p trivzor --features gui-subsystem --target-dir $guiTarget
    if ($LASTEXITCODE -ne 0) { throw 'GUI release-mode build failed' }
    $metadataJson = (& cargo metadata --locked --format-version 1) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'Locked metadata failed' }
    $metadata = $metadataJson | ConvertFrom-Json
    $app = @($metadata.packages | Where-Object { $_.name -eq 'trivzor' -and $null -eq $_.source })
    if ($app.Count -ne 1 -or $app[0].version -notmatch '^\d+\.\d+\.\d+$') {
        throw 'Unexpected application identity'
    }
    $version = $app[0].version
    $cliExe = Join-Path $metadata.target_directory "$target/release/trivzor.exe"
    $exe = Join-Path $guiTarget "$target/release/trivzor.exe"
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or
        -not (Test-Path -LiteralPath $cliExe -PathType Leaf)) { throw 'Missing release executable' }
    function Assert-PeSubsystem([string] $Path, [uint16] $Subsystem) {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -lt 256 -or [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d) { throw 'Invalid DOS header' }
        $pe = [BitConverter]::ToUInt32($bytes, 60)
        if ($pe -gt ($bytes.Length - 96) -or [BitConverter]::ToUInt32($bytes, [int]$pe) -ne 0x4550) { throw 'Invalid PE header' }
        $optional = [int]$pe + 24
        if ([BitConverter]::ToUInt16($bytes, [int]$pe + 4) -ne 0x8664 -or
            [BitConverter]::ToUInt16($bytes, [int]$pe + 20) -lt 70 -or
            [BitConverter]::ToUInt16($bytes, $optional) -ne 0x20b -or
            [BitConverter]::ToUInt16($bytes, $optional + 68) -ne $Subsystem) { throw 'Unexpected PE machine or subsystem' }
    }
    Assert-PeSubsystem $exe 2
    Assert-PeSubsystem $cliExe 3
    Write-Output 'Verified PE x64 subsystems: GUI=2, CLI=3.'

    $output = New-Item -ItemType Directory -Path $OutputDirectory -Force
    $work = Join-Path $env:RUNNER_TEMP ('trivzor-package-' + [guid]::NewGuid().ToString('N'))
    $stage = New-Item -ItemType Directory -Path (Join-Path $work 'stage') -Force
    $unpack = Join-Path $work 'unpacked'
    $licenses = New-Item -ItemType Directory -Path (Join-Path $stage.FullName 'licenses')
    Copy-Item -LiteralPath $exe -Destination (Join-Path $stage.FullName 'trivzor.exe')
    Copy-Item -LiteralPath $cliExe -Destination (Join-Path $stage.FullName 'trivzor-cli.exe')
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination (Join-Path $stage.FullName 'LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $root 'docs/PORTABLE-TEST.md') -Destination (Join-Path $stage.FullName 'START-HERE.md')
    Copy-Item -LiteralPath (Join-Path $root 'docs/CLIENT-ACCEPTANCE.md') -Destination (Join-Path $stage.FullName 'CLIENT-ACCEPTANCE.md')
    Copy-Item -LiteralPath (Join-Path $root 'scripts/client-check.ps1') -Destination (Join-Path $stage.FullName 'CLIENT-CHECK.ps1')

    $expected = @('roxmltree@0.20.0', 'windows-link@0.2.1', 'windows-sys@0.61.2')
    $packages = @($metadata.packages | Where-Object { $null -ne $_.source })
    $actual = @($packages | ForEach-Object { "$($_.name)@$($_.version)" } | Sort-Object)
    if (($actual -join ',') -ne ($expected -join ',')) { throw 'Unexpected resolved registry inventory' }
    $notices = @()
    foreach ($package in $packages) {
        if ($package.source -ne 'registry+https://github.com/rust-lang/crates.io-index' -or
            $package.license -notin @('MIT OR Apache-2.0', 'Apache-2.0 OR MIT')) {
            throw 'Unexpected dependency source or license'
        }
        $source = Split-Path -Parent $package.manifest_path
        $files = @(Get-ChildItem -LiteralPath $source -File | Where-Object {
            $_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE)([._-]|$)'
        })
        if ($files.Count -eq 0) { throw "Missing upstream license files for $($package.name)" }
        $dest = New-Item -ItemType Directory -Path (Join-Path $licenses.FullName "$($package.name)-$($package.version)")
        foreach ($file in $files) {
            Copy-Item -LiteralPath $file.FullName -Destination $dest.FullName
        }
        $notices += "$($package.name) $($package.version): $($package.license)"
    }
    $notices | Sort-Object | Set-Content -LiteralPath (Join-Path $licenses.FullName 'INVENTORY.txt') -Encoding utf8
    $toolchain = @(& rustc -Vv)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot record toolchain' }
    $exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    $cliHash = (Get-FileHash -LiteralPath $cliExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $lockHash = (Get-FileHash -LiteralPath (Join-Path $root 'Cargo.lock') -Algorithm SHA256).Hash.ToLowerInvariant()
    $signature = (Get-AuthenticodeSignature -LiteralPath $exe).Status.ToString()
    $cliSignature = (Get-AuthenticodeSignature -LiteralPath $cliExe).Status.ToString()
    if ($signature -ne 'NotSigned' -or $cliSignature -ne 'NotSigned') { throw 'Unexpected executable signing status' }
    @(
        'Trivzor M0 CI test package; NOT a published release'
        "version=$version"
        "checkout=$head"
        "tree=$tree"
        "target=$target"
        "cargo_lock_sha256=$lockHash"
        "executable_sha256=$exeHash"
        "gui_subsystem=2"
        "cli_sha256=$cliHash"
        "cli_subsystem=3"
        "authenticode=$signature"
        "cli_authenticode=$cliSignature"
        $toolchain
    ) | Set-Content -LiteralPath (Join-Path $stage.FullName 'BUILD.txt') -Encoding utf8

    $zipName = 'trivzor-m0-windows-x64.zip'
    $zip = Join-Path $output.FullName $zipName
    if (Test-Path -LiteralPath $zip) { throw 'Refusing to overwrite an existing package' }
    Compress-Archive -Path (Join-Path $stage.FullName '*') -DestinationPath $zip -CompressionLevel Optimal
    Expand-Archive -LiteralPath $zip -DestinationPath $unpack
    $unpackedExe = Join-Path $unpack 'trivzor.exe'
    if ((Get-FileHash -LiteralPath $unpackedExe -Algorithm SHA256).Hash.ToLowerInvariant() -ne $exeHash) {
        throw 'Archive executable hash mismatch'
    }
    # Re-extract and verify every packaged file, not just the executable.
    $sourceFiles = @(Get-ChildItem -LiteralPath $stage.FullName -Recurse -File)
    $unpackedFiles = @(Get-ChildItem -LiteralPath $unpack -Recurse -File)
    if ($sourceFiles.Count -ne $unpackedFiles.Count) { throw 'Archive file count mismatch' }
    foreach ($file in $sourceFiles) {
        $relative = [IO.Path]::GetRelativePath($stage.FullName, $file.FullName)
        $restored = Join-Path $unpack $relative
        if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne
            (Get-FileHash -LiteralPath $restored -Algorithm SHA256).Hash) {
            throw "Archive content mismatch: $relative"
        }
    }
    $unpackedCli = Join-Path $unpack 'trivzor-cli.exe'
    Assert-PeSubsystem $unpackedExe 2
    Assert-PeSubsystem $unpackedCli 3
    function Assert-VersionInfo([string] $Path, [string] $Description, [string] $InternalName, [string] $OriginalName) {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        $expected = [version]("$version.0")
        $file = [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
        $product = [version]::new($info.ProductMajorPart, $info.ProductMinorPart, $info.ProductBuildPart, $info.ProductPrivatePart)
        if ($file -ne $expected -or $product -ne $expected -or
            $info.FileVersion -ne $version -or $info.ProductVersion -ne $version -or
            $info.ProductName -ne 'Trivzor' -or $info.CompanyName -ne 'Stanley Lloyd' -or
            $info.FileDescription -ne $Description -or $info.InternalName -ne $InternalName -or
            $info.OriginalFilename -ne $OriginalName -or $info.LegalCopyright -ne 'Copyright (c) 2026 Stanley Lloyd' -or
            [string]::IsNullOrWhiteSpace($info.Language)) {
            throw "Incorrect embedded VERSIONINFO: $OriginalName"
        }
    }
    Assert-VersionInfo $unpackedExe 'Trivzor - Personal Security & Privacy Monitor' 'trivzor' 'trivzor.exe'
    Assert-VersionInfo $unpackedCli 'Trivzor - Command-line diagnostics' 'trivzor-cli' 'trivzor-cli.exe'
    Write-Output "Extracted GUI and CLI: Windows version metadata verified ($version)."
    $reported = & $unpackedCli --version
    if ($LASTEXITCODE -ne 0 -or $reported -ne "Trivzor $version") { throw 'Packaged version smoke failed' }
    & $unpackedCli --lang=en health
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only health smoke failed' }
    $localizedHealth = @(& $unpackedCli --lang=ru health)
    if ($LASTEXITCODE -ne 0 -or ($localizedHealth -join "`n") -notmatch 'Снимок|снимок системной политики аудита' -or
        ($localizedHealth -join "`n") -notmatch 'Вход в систему:') {
        throw 'Packaged Russian health presentation failed'
    }
    Write-Output 'Extracted CLI: explicit Russian and English health presentation verified.'
    $adminEnglish = @(& $unpackedCli --lang=en admin-health)
    if ($LASTEXITCODE -ne 0 -or $adminEnglish -notcontains 'Service and channel states do not establish network exposure, remote access, command execution or event delivery. No settings changed.' -or @($adminEnglish | Where-Object { $_ -match ' (service|channel) \(sample\): ' }).Count -ne 9) {
        throw 'Packaged administration prerequisite sample failed'
    }
    $adminRussian = @(& $unpackedCli --lang=ru admin-health)
    if ($LASTEXITCODE -ne 0 -or @($adminRussian | Where-Object { $_ -match '^(Служба|Канал) .+ \(снимок\): ' }).Count -ne 9) {
        throw 'Packaged Russian administration prerequisite presentation failed'
    }
    Write-Output 'Extracted CLI: nine read-only administration prerequisite states in English and Russian.'
    $consent = @(& $unpackedCli --lang=en consent-health)
    $consentExit = $LASTEXITCODE
    if ($consentExit -notin @(0,1) -or
        @($consent | Where-Object { $_ -cmatch '^(camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$' }).Count -ne 2 -or
        $consent -cnotcontains 'ConsentStore records only; coverage unknown.') {
        throw 'Packaged ConsentStore aggregate contract failed'
    }
    Write-Output 'Extracted CLI: bounded ConsentStore aggregate contract; actual device use not established.'
    $inventory = @(& $unpackedCli --lang=en remote-inventory)
    if ($LASTEXITCODE -notin @(0,1) -or
        @($inventory | Where-Object { $_ -cmatch '^IPv[46] TCP (22|445|3389|5985|5986) \(.+\): loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$' }).Count -lt 5 -or
        @($inventory | Where-Object { $_ -cmatch '^(AnyDesk|RustDesk|TeamViewer|Chrome Remote Desktop|Quick Assist|VNC|OpenSSH server): process name matches=\d+$' }).Count -ne 7 -or
        @($inventory | Where-Object { $_ -cmatch '^Inventory (TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\):' }).Count -ne 11 -or
        @($inventory | Where-Object { $_ -cmatch '^IPv[46] TCP non-loopback owner recheck \(bounded\): (?:selected=[0-8] live=[0-8] unresolved=[0-8] capped=[01]|unavailable) \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        $inventory -cnotcontains 'Sampled TCP listeners, established endpoints and name/service hints. Publisher unverified. No proof of remote control, network reachability, installation completeness or active remote sessions.') {
        throw 'Packaged remote inventory aggregate contract failed'
    }
    Write-Output 'Extracted CLI: local listener, established endpoint and name-match inventory; no remote reachability or session claim.'
    $privacyHealth = @(& $unpackedCli --lang=en privacy-health)
    if ($LASTEXITCODE -ne 0 -or $privacyHealth.Count -ne 4 -or $privacyHealth -notcontains 'Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.' -or @($privacyHealth | Where-Object { $_ -cmatch '^DXGI lifecycle manifest: available \(2 descriptors; keyword 0x[0-9a-f]{16}\)\.$' }).Count -ne 1 -or @($privacyHealth | Where-Object { $_ -cmatch '^DXGI frame manifest: available \(2 descriptors; keyword 0x[0-9a-f]{16}\)\.$' }).Count -ne 1) {
        throw 'Packaged read-only DXGI metadata health failed'
    }
    if (@($privacyHealth | Where-Object { $_ -cmatch '^ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 1) { throw 'Packaged ETW controller identity missing' }
    $privacyRu = @(& $unpackedCli --lang=ru privacy-health)
    if ($LASTEXITCODE -ne 0 -or $privacyRu.Count -ne 4 -or $privacyRu -notcontains 'Мониторинг событий приватности не активен. Покрытие записи экрана и перехвата клавиатуры неизвестно.' -or @($privacyRu | Where-Object { $_ -cmatch '^Манифест кадров DXGI: доступен \(2 дескриптора; маска 0x[0-9a-f]{16}\)\.$' }).Count -ne 1) {
        throw 'Packaged Russian privacy health presentation failed'
    }
    if (@($privacyRu | Where-Object { $_ -cmatch '^Стандартный признак прав контроллера ETW: (?:присутствует|отсутствует|неизвестно)\. Разрешения не проверены\.$' }).Count -ne 1) { throw 'Packaged Russian ETW controller identity missing' }
    $inactive = Start-Process -FilePath $unpackedCli -ArgumentList @('privacy', '--experimental', '1') -NoNewWindow -Wait -PassThru
    if ($inactive.ExitCode -ne 1) { throw 'Packaged CLI unexpectedly accepts hosted experimental command' }
    Write-Output 'Extracted CLI: bilingual read-only DXGI manifest health; tracing command excluded.'
    & $unpackedCli --lang=en sessions-history
    if ($LASTEXITCODE -ne 0) { throw 'Packaged Terminal Services history smoke failed' }
    & $unpackedCli --lang=en sessions-watch 1
    if ($LASTEXITCODE -ne 0) { throw 'Packaged Terminal Services subscription smoke failed' }
    $adminHistory = @(& $unpackedCli --lang=ru admin-history)
    if ($LASTEXITCODE -ne 0 -or -not ($adminHistory -match '^Записи WinRM / WMI')) { throw 'Packaged WinRM / WMI history smoke failed' }
    $adminLive = @(& $unpackedCli --lang=en admin-watch 1)
    if ($LASTEXITCODE -ne 0 -or @($adminLive | Where-Object { $_ -match '^.+ \((6|91|5858)\): \d+ \| subscription open$' }).Count -ne 3) { throw 'Packaged WinRM / WMI future-only smoke failed' }
    Write-Output 'Extracted CLI: WinRM / WMI bounded history and future-only subscriptions.'
    & $unpackedCli --lang=en smb-sessions
    if ($LASTEXITCODE -ne 0) { throw 'Packaged SMB server session sample smoke failed' }
    & $unpackedCli sessions
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only session smoke incomplete' }
    & $unpackedCli snapshot --counts-only
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only diagnostic snapshot incomplete' }
    $clientReport = @(& (Join-Path $unpack 'CLIENT-CHECK.ps1'))
    foreach ($name in @('health','admin-health','privacy-health','sessions','smb-sessions','sessions-history','admin-history','snapshot','security-watch','sessions-watch','admin-watch')) {
        if (@($clientReport | Where-Object { $_ -ceq "probe=$name result=completed exit=0" }).Count -ne 1) {
            throw "Packaged client check incomplete: $name"
        }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^probe=consent-health result=(completed|incomplete) exit=[01]$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  (camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$' }).Count -ne 2) {
        throw 'Packaged client check missing ConsentStore aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^probe=remote-inventory result=(completed|incomplete) exit=[01]$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP (22|445|3389|5985|5986) \(.+\): loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$' }).Count -lt 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP non-loopback owner recheck \(bounded\): (?:selected=[0-8] live=[0-8] unresolved=[0-8] capped=[01]|unavailable) \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^  IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Inventory (TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\):' }).Count -ne 11) {
        throw 'Packaged client check missing remote inventory aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 2) { throw 'Client check missing controller identity aggregates' }
    foreach ($expectedRow in @(
        "checkout=$head", "tree=$tree", "gui_sha256=$exeHash", "cli_sha256=$cliHash",
        'package_metadata_hashes=matched; publisher authenticity not established',
        '  Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.'
    )) {
        if ($clientReport -cnotcontains $expectedRow) { throw 'Client check missing expected provenance or limitation' }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  (TermService|LanmanServer|RemoteRegistry|WinRM|Winmgmt) service \(sample\):' }).Count -ne 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Microsoft-Windows-.+ channel \(sample\):' }).Count -ne 4 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): \d+ \| subscription open$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): (?:[0-7]|8\+)$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ observations=\d+ rejected=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  SMB server session entries \(sampled state\): \d+$' }).Count -ne 1) {
        throw 'Client check missing expected aggregate rows'
    }
    Write-Output 'Extracted client check: eleven completed existing probes plus ConsentStore and remote inventory aggregate contracts, provenance and coverage limitations verified.'
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TrivzorIconGate {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint ExtractIconExW(string path, int index, IntPtr large, IntPtr small, uint count);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ExtractIconExW(string path, int index, IntPtr large, out IntPtr small, uint count);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool DestroyIcon(IntPtr icon);
    public static bool HasIconResource(string path, int id) {
        IntPtr icon = IntPtr.Zero;
        try {
            return ExtractIconExW(path, -id, IntPtr.Zero, out icon, 1) == 1 && icon != IntPtr.Zero;
        } finally {
            if (icon != IntPtr.Zero) DestroyIcon(icon);
        }
    }
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern UIntPtr GetClassLongPtrW(IntPtr hwnd, int index);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern ushort GetUserDefaultUILanguage();
}
'@
    if ([TrivzorIconGate]::ExtractIconExW($unpackedExe, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -ne 2) {
        throw 'Packaged executable does not contain exactly two icon groups'
    }
    foreach ($binary in @($unpackedExe, $unpackedCli)) {
        if (-not [TrivzorIconGate]::HasIconResource($binary, 101) -or
            -not [TrivzorIconGate]::HasIconResource($binary, 102)) {
            throw 'Cannot extract primary or degraded tray resource by ID'
        }
    }
    Write-Output 'Extracted GUI and CLI: primary and degraded tray icon resources verified.'
    # Launch the exact extracted GUI executable, verify its own visible
    # native window, then request ordinary close and require exit code zero.
    # This is a disposable CI process; forced cleanup is a failure, not PASS.
    $englishTitle = 'Trivzor | Activity and coverage (M0)'
    $russianTitle = 'Trivzor | Активность и покрытие (M0)'
    $defaultTitle = if (([TrivzorIconGate]::GetUserDefaultUILanguage() -band 0x3ff) -eq 0x19) { $russianTitle } else { $englishTitle }
    foreach ($case in @(
        @{ Argument = $null; Title = $defaultTitle },
        @{ Argument = '--lang=ru'; Title = $russianTitle }
    )) {
        $launch = @{ FilePath = $unpackedExe; WorkingDirectory = $unpack; PassThru = $true }
        if ($case.Argument) { $launch.ArgumentList = @($case.Argument) }
        $process = Start-Process @launch
        try {
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            $ready = $false
            while ($deadline.Elapsed.TotalSeconds -lt 15) {
                $process.Refresh()
                if ($process.HasExited) { throw 'Packaged GUI exited before launch acceptance' }
                if ($process.MainWindowHandle -ne [IntPtr]::Zero -and
                    $process.MainWindowTitle -eq $case.Title) {
                    $ready = $true
                    break
                }
                Start-Sleep -Milliseconds 100
            }
            if (-not $ready) { throw 'Packaged native GUI window not observed on hosted desktop' }
            if ([TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -14).ToUInt64() -eq 0 -or
                [TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -34).ToUInt64() -eq 0) {
                throw 'Packaged window lacks native large or small icon'
            }
            Write-Output 'Extracted GUI: both embedded icon groups and native class icons verified.'
            if (-not $process.CloseMainWindow()) { throw 'Packaged GUI rejected normal close request' }
            if (-not $process.WaitForExit(10000)) { throw 'Packaged GUI did not exit after normal close' }
            if ($process.ExitCode -ne 0) { throw 'Packaged GUI returned a nonzero exit code' }
            Write-Output 'Extracted release-mode executable: native window observed; normal close exit 0.'
        } finally {
            if (-not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Failed to clean up owned CI test process' }
            }
            $process.Dispose()
        }
    }
    Write-Output 'Extracted GUI: Windows UI-language default and explicit Russian launch verified.'
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $zipName" | Set-Content -LiteralPath (Join-Path $output.FullName 'SHA256SUMS.txt') -Encoding utf8
    Write-Output "CI package verified: $zipName SHA256=$hash, checkout=$head, tree=$tree, unsigned"
} finally {
    Pop-Location
}
 }).Count -ne 2 -or
        @($inventory | Where-Object { $_ -cmatch '^IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        $inventory -cnotcontains 'Sampled TCP listeners, established endpoints and name/service hints. Publisher unverified. No proof of remote control, network reachability, installation completeness or active remote sessions.') {
        throw 'Packaged remote inventory aggregate contract failed'
    }
    Write-Output 'Extracted CLI: local listener, established endpoint and name-match inventory; no remote reachability or session claim.'
    $privacyHealth = @(& $unpackedCli --lang=en privacy-health)
    if ($LASTEXITCODE -ne 0 -or $privacyHealth.Count -ne 4 -or $privacyHealth -notcontains 'Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.' -or @($privacyHealth | Where-Object { $_ -cmatch '^DXGI lifecycle manifest: available \(2 descriptors; keyword 0x[0-9a-f]{16}\)\.$' }).Count -ne 1 -or @($privacyHealth | Where-Object { $_ -cmatch '^DXGI frame manifest: available \(2 descriptors; keyword 0x[0-9a-f]{16}\)\.$' }).Count -ne 1) {
        throw 'Packaged read-only DXGI metadata health failed'
    }
    if (@($privacyHealth | Where-Object { $_ -cmatch '^ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 1) { throw 'Packaged ETW controller identity missing' }
    $privacyRu = @(& $unpackedCli --lang=ru privacy-health)
    if ($LASTEXITCODE -ne 0 -or $privacyRu.Count -ne 4 -or $privacyRu -notcontains 'Мониторинг событий приватности не активен. Покрытие записи экрана и перехвата клавиатуры неизвестно.' -or @($privacyRu | Where-Object { $_ -cmatch '^Манифест кадров DXGI: доступен \(2 дескриптора; маска 0x[0-9a-f]{16}\)\.$' }).Count -ne 1) {
        throw 'Packaged Russian privacy health presentation failed'
    }
    if (@($privacyRu | Where-Object { $_ -cmatch '^Стандартный признак прав контроллера ETW: (?:присутствует|отсутствует|неизвестно)\. Разрешения не проверены\.$' }).Count -ne 1) { throw 'Packaged Russian ETW controller identity missing' }
    $inactive = Start-Process -FilePath $unpackedCli -ArgumentList @('privacy', '--experimental', '1') -NoNewWindow -Wait -PassThru
    if ($inactive.ExitCode -ne 1) { throw 'Packaged CLI unexpectedly accepts hosted experimental command' }
    Write-Output 'Extracted CLI: bilingual read-only DXGI manifest health; tracing command excluded.'
    & $unpackedCli --lang=en sessions-history
    if ($LASTEXITCODE -ne 0) { throw 'Packaged Terminal Services history smoke failed' }
    & $unpackedCli --lang=en sessions-watch 1
    if ($LASTEXITCODE -ne 0) { throw 'Packaged Terminal Services subscription smoke failed' }
    $adminHistory = @(& $unpackedCli --lang=ru admin-history)
    if ($LASTEXITCODE -ne 0 -or -not ($adminHistory -match '^Записи WinRM / WMI')) { throw 'Packaged WinRM / WMI history smoke failed' }
    $adminLive = @(& $unpackedCli --lang=en admin-watch 1)
    if ($LASTEXITCODE -ne 0 -or @($adminLive | Where-Object { $_ -match '^.+ \((6|91|5858)\): \d+ \| subscription open$' }).Count -ne 3) { throw 'Packaged WinRM / WMI future-only smoke failed' }
    Write-Output 'Extracted CLI: WinRM / WMI bounded history and future-only subscriptions.'
    & $unpackedCli --lang=en smb-sessions
    if ($LASTEXITCODE -ne 0) { throw 'Packaged SMB server session sample smoke failed' }
    & $unpackedCli sessions
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only session smoke incomplete' }
    & $unpackedCli snapshot --counts-only
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only diagnostic snapshot incomplete' }
    $clientReport = @(& (Join-Path $unpack 'CLIENT-CHECK.ps1'))
    foreach ($name in @('health','admin-health','privacy-health','sessions','smb-sessions','sessions-history','admin-history','snapshot','security-watch','sessions-watch','admin-watch')) {
        if (@($clientReport | Where-Object { $_ -ceq "probe=$name result=completed exit=0" }).Count -ne 1) {
            throw "Packaged client check incomplete: $name"
        }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^probe=consent-health result=(completed|incomplete) exit=[01]$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  (camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$' }).Count -ne 2) {
        throw 'Packaged client check missing ConsentStore aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^probe=remote-inventory result=(completed|incomplete) exit=[01]$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP (22|445|3389|5985|5986) \(.+\): loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$' }).Count -lt 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^  IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Inventory (TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\):' }).Count -ne 11) {
        throw 'Packaged client check missing remote inventory aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 2) { throw 'Client check missing controller identity aggregates' }
    foreach ($expectedRow in @(
        "checkout=$head", "tree=$tree", "gui_sha256=$exeHash", "cli_sha256=$cliHash",
        'package_metadata_hashes=matched; publisher authenticity not established',
        '  Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.'
    )) {
        if ($clientReport -cnotcontains $expectedRow) { throw 'Client check missing expected provenance or limitation' }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  (TermService|LanmanServer|RemoteRegistry|WinRM|Winmgmt) service \(sample\):' }).Count -ne 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Microsoft-Windows-.+ channel \(sample\):' }).Count -ne 4 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): \d+ \| subscription open$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): (?:[0-7]|8\+)$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ observations=\d+ rejected=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  SMB server session entries \(sampled state\): \d+$' }).Count -ne 1) {
        throw 'Client check missing expected aggregate rows'
    }
    Write-Output 'Extracted client check: eleven completed existing probes plus ConsentStore and remote inventory aggregate contracts, provenance and coverage limitations verified.'
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TrivzorIconGate {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint ExtractIconExW(string path, int index, IntPtr large, IntPtr small, uint count);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ExtractIconExW(string path, int index, IntPtr large, out IntPtr small, uint count);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool DestroyIcon(IntPtr icon);
    public static bool HasIconResource(string path, int id) {
        IntPtr icon = IntPtr.Zero;
        try {
            return ExtractIconExW(path, -id, IntPtr.Zero, out icon, 1) == 1 && icon != IntPtr.Zero;
        } finally {
            if (icon != IntPtr.Zero) DestroyIcon(icon);
        }
    }
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern UIntPtr GetClassLongPtrW(IntPtr hwnd, int index);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern ushort GetUserDefaultUILanguage();
}
'@
    if ([TrivzorIconGate]::ExtractIconExW($unpackedExe, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -ne 2) {
        throw 'Packaged executable does not contain exactly two icon groups'
    }
    foreach ($binary in @($unpackedExe, $unpackedCli)) {
        if (-not [TrivzorIconGate]::HasIconResource($binary, 101) -or
            -not [TrivzorIconGate]::HasIconResource($binary, 102)) {
            throw 'Cannot extract primary or degraded tray resource by ID'
        }
    }
    Write-Output 'Extracted GUI and CLI: primary and degraded tray icon resources verified.'
    # Launch the exact extracted GUI executable, verify its own visible
    # native window, then request ordinary close and require exit code zero.
    # This is a disposable CI process; forced cleanup is a failure, not PASS.
    $englishTitle = 'Trivzor | Activity and coverage (M0)'
    $russianTitle = 'Trivzor | Активность и покрытие (M0)'
    $defaultTitle = if (([TrivzorIconGate]::GetUserDefaultUILanguage() -band 0x3ff) -eq 0x19) { $russianTitle } else { $englishTitle }
    foreach ($case in @(
        @{ Argument = $null; Title = $defaultTitle },
        @{ Argument = '--lang=ru'; Title = $russianTitle }
    )) {
        $launch = @{ FilePath = $unpackedExe; WorkingDirectory = $unpack; PassThru = $true }
        if ($case.Argument) { $launch.ArgumentList = @($case.Argument) }
        $process = Start-Process @launch
        try {
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            $ready = $false
            while ($deadline.Elapsed.TotalSeconds -lt 15) {
                $process.Refresh()
                if ($process.HasExited) { throw 'Packaged GUI exited before launch acceptance' }
                if ($process.MainWindowHandle -ne [IntPtr]::Zero -and
                    $process.MainWindowTitle -eq $case.Title) {
                    $ready = $true
                    break
                }
                Start-Sleep -Milliseconds 100
            }
            if (-not $ready) { throw 'Packaged native GUI window not observed on hosted desktop' }
            if ([TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -14).ToUInt64() -eq 0 -or
                [TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -34).ToUInt64() -eq 0) {
                throw 'Packaged window lacks native large or small icon'
            }
            Write-Output 'Extracted GUI: both embedded icon groups and native class icons verified.'
            if (-not $process.CloseMainWindow()) { throw 'Packaged GUI rejected normal close request' }
            if (-not $process.WaitForExit(10000)) { throw 'Packaged GUI did not exit after normal close' }
            if ($process.ExitCode -ne 0) { throw 'Packaged GUI returned a nonzero exit code' }
            Write-Output 'Extracted release-mode executable: native window observed; normal close exit 0.'
        } finally {
            if (-not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Failed to clean up owned CI test process' }
            }
            $process.Dispose()
        }
    }
    Write-Output 'Extracted GUI: Windows UI-language default and explicit Russian launch verified.'
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $zipName" | Set-Content -LiteralPath (Join-Path $output.FullName 'SHA256SUMS.txt') -Encoding utf8
    Write-Output "CI package verified: $zipName SHA256=$hash, checkout=$head, tree=$tree, unsigned"
} finally {
    Pop-Location
}
 }).Count -ne 2 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^  IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Inventory (TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\):' }).Count -ne 11) {
        throw 'Packaged client check missing remote inventory aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 2) { throw 'Client check missing controller identity aggregates' }
    foreach ($expectedRow in @(
        "checkout=$head", "tree=$tree", "gui_sha256=$exeHash", "cli_sha256=$cliHash",
        'package_metadata_hashes=matched; publisher authenticity not established',
        '  Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.'
    )) {
        if ($clientReport -cnotcontains $expectedRow) { throw 'Client check missing expected provenance or limitation' }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  (TermService|LanmanServer|RemoteRegistry|WinRM|Winmgmt) service \(sample\):' }).Count -ne 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Microsoft-Windows-.+ channel \(sample\):' }).Count -ne 4 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): \d+ \| subscription open$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): (?:[0-7]|8\+)$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ observations=\d+ rejected=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  SMB server session entries \(sampled state\): \d+$' }).Count -ne 1) {
        throw 'Client check missing expected aggregate rows'
    }
    Write-Output 'Extracted client check: eleven completed existing probes plus ConsentStore and remote inventory aggregate contracts, provenance and coverage limitations verified.'
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TrivzorIconGate {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint ExtractIconExW(string path, int index, IntPtr large, IntPtr small, uint count);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ExtractIconExW(string path, int index, IntPtr large, out IntPtr small, uint count);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool DestroyIcon(IntPtr icon);
    public static bool HasIconResource(string path, int id) {
        IntPtr icon = IntPtr.Zero;
        try {
            return ExtractIconExW(path, -id, IntPtr.Zero, out icon, 1) == 1 && icon != IntPtr.Zero;
        } finally {
            if (icon != IntPtr.Zero) DestroyIcon(icon);
        }
    }
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern UIntPtr GetClassLongPtrW(IntPtr hwnd, int index);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern ushort GetUserDefaultUILanguage();
}
'@
    if ([TrivzorIconGate]::ExtractIconExW($unpackedExe, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -ne 2) {
        throw 'Packaged executable does not contain exactly two icon groups'
    }
    foreach ($binary in @($unpackedExe, $unpackedCli)) {
        if (-not [TrivzorIconGate]::HasIconResource($binary, 101) -or
            -not [TrivzorIconGate]::HasIconResource($binary, 102)) {
            throw 'Cannot extract primary or degraded tray resource by ID'
        }
    }
    Write-Output 'Extracted GUI and CLI: primary and degraded tray icon resources verified.'
    # Launch the exact extracted GUI executable, verify its own visible
    # native window, then request ordinary close and require exit code zero.
    # This is a disposable CI process; forced cleanup is a failure, not PASS.
    $englishTitle = 'Trivzor | Activity and coverage (M0)'
    $russianTitle = 'Trivzor | Активность и покрытие (M0)'
    $defaultTitle = if (([TrivzorIconGate]::GetUserDefaultUILanguage() -band 0x3ff) -eq 0x19) { $russianTitle } else { $englishTitle }
    foreach ($case in @(
        @{ Argument = $null; Title = $defaultTitle },
        @{ Argument = '--lang=ru'; Title = $russianTitle }
    )) {
        $launch = @{ FilePath = $unpackedExe; WorkingDirectory = $unpack; PassThru = $true }
        if ($case.Argument) { $launch.ArgumentList = @($case.Argument) }
        $process = Start-Process @launch
        try {
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            $ready = $false
            while ($deadline.Elapsed.TotalSeconds -lt 15) {
                $process.Refresh()
                if ($process.HasExited) { throw 'Packaged GUI exited before launch acceptance' }
                if ($process.MainWindowHandle -ne [IntPtr]::Zero -and
                    $process.MainWindowTitle -eq $case.Title) {
                    $ready = $true
                    break
                }
                Start-Sleep -Milliseconds 100
            }
            if (-not $ready) { throw 'Packaged native GUI window not observed on hosted desktop' }
            if ([TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -14).ToUInt64() -eq 0 -or
                [TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -34).ToUInt64() -eq 0) {
                throw 'Packaged window lacks native large or small icon'
            }
            Write-Output 'Extracted GUI: both embedded icon groups and native class icons verified.'
            if (-not $process.CloseMainWindow()) { throw 'Packaged GUI rejected normal close request' }
            if (-not $process.WaitForExit(10000)) { throw 'Packaged GUI did not exit after normal close' }
            if ($process.ExitCode -ne 0) { throw 'Packaged GUI returned a nonzero exit code' }
            Write-Output 'Extracted release-mode executable: native window observed; normal close exit 0.'
        } finally {
            if (-not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Failed to clean up owned CI test process' }
            }
            $process.Dispose()
        }
    }
    Write-Output 'Extracted GUI: Windows UI-language default and explicit Russian launch verified.'
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $zipName" | Set-Content -LiteralPath (Join-Path $output.FullName 'SHA256SUMS.txt') -Encoding utf8
    Write-Output "CI package verified: $zipName SHA256=$hash, checkout=$head, tree=$tree, unsigned"
} finally {
    Pop-Location
}
 }).Count -ne 2 -or
        @($inventory | Where-Object { $_ -cmatch '^IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        $inventory -cnotcontains 'Sampled TCP listeners, established endpoints and name/service hints. Publisher unverified. No proof of remote control, network reachability, installation completeness or active remote sessions.') {
        throw 'Packaged remote inventory aggregate contract failed'
    }
    Write-Output 'Extracted CLI: local listener, established endpoint and name-match inventory; no remote reachability or session claim.'
    $privacyHealth = @(& $unpackedCli --lang=en privacy-health)
    if ($LASTEXITCODE -ne 0 -or $privacyHealth.Count -ne 4 -or $privacyHealth -notcontains 'Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.' -or @($privacyHealth | Where-Object { $_ -cmatch '^DXGI lifecycle manifest: available \(2 descriptors; keyword 0x[0-9a-f]{16}\)\.$' }).Count -ne 1 -or @($privacyHealth | Where-Object { $_ -cmatch '^DXGI frame manifest: available \(2 descriptors; keyword 0x[0-9a-f]{16}\)\.$' }).Count -ne 1) {
        throw 'Packaged read-only DXGI metadata health failed'
    }
    if (@($privacyHealth | Where-Object { $_ -cmatch '^ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 1) { throw 'Packaged ETW controller identity missing' }
    $privacyRu = @(& $unpackedCli --lang=ru privacy-health)
    if ($LASTEXITCODE -ne 0 -or $privacyRu.Count -ne 4 -or $privacyRu -notcontains 'Мониторинг событий приватности не активен. Покрытие записи экрана и перехвата клавиатуры неизвестно.' -or @($privacyRu | Where-Object { $_ -cmatch '^Манифест кадров DXGI: доступен \(2 дескриптора; маска 0x[0-9a-f]{16}\)\.$' }).Count -ne 1) {
        throw 'Packaged Russian privacy health presentation failed'
    }
    if (@($privacyRu | Where-Object { $_ -cmatch '^Стандартный признак прав контроллера ETW: (?:присутствует|отсутствует|неизвестно)\. Разрешения не проверены\.$' }).Count -ne 1) { throw 'Packaged Russian ETW controller identity missing' }
    $inactive = Start-Process -FilePath $unpackedCli -ArgumentList @('privacy', '--experimental', '1') -NoNewWindow -Wait -PassThru
    if ($inactive.ExitCode -ne 1) { throw 'Packaged CLI unexpectedly accepts hosted experimental command' }
    Write-Output 'Extracted CLI: bilingual read-only DXGI manifest health; tracing command excluded.'
    & $unpackedCli --lang=en sessions-history
    if ($LASTEXITCODE -ne 0) { throw 'Packaged Terminal Services history smoke failed' }
    & $unpackedCli --lang=en sessions-watch 1
    if ($LASTEXITCODE -ne 0) { throw 'Packaged Terminal Services subscription smoke failed' }
    $adminHistory = @(& $unpackedCli --lang=ru admin-history)
    if ($LASTEXITCODE -ne 0 -or -not ($adminHistory -match '^Записи WinRM / WMI')) { throw 'Packaged WinRM / WMI history smoke failed' }
    $adminLive = @(& $unpackedCli --lang=en admin-watch 1)
    if ($LASTEXITCODE -ne 0 -or @($adminLive | Where-Object { $_ -match '^.+ \((6|91|5858)\): \d+ \| subscription open$' }).Count -ne 3) { throw 'Packaged WinRM / WMI future-only smoke failed' }
    Write-Output 'Extracted CLI: WinRM / WMI bounded history and future-only subscriptions.'
    & $unpackedCli --lang=en smb-sessions
    if ($LASTEXITCODE -ne 0) { throw 'Packaged SMB server session sample smoke failed' }
    & $unpackedCli sessions
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only session smoke incomplete' }
    & $unpackedCli snapshot --counts-only
    if ($LASTEXITCODE -ne 0) { throw 'Packaged read-only diagnostic snapshot incomplete' }
    $clientReport = @(& (Join-Path $unpack 'CLIENT-CHECK.ps1'))
    foreach ($name in @('health','admin-health','privacy-health','sessions','smb-sessions','sessions-history','admin-history','snapshot','security-watch','sessions-watch','admin-watch')) {
        if (@($clientReport | Where-Object { $_ -ceq "probe=$name result=completed exit=0" }).Count -ne 1) {
            throw "Packaged client check incomplete: $name"
        }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^probe=consent-health result=(completed|incomplete) exit=[01]$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  (camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$' }).Count -ne 2) {
        throw 'Packaged client check missing ConsentStore aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^probe=remote-inventory result=(completed|incomplete) exit=[01]$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP (22|445|3389|5985|5986) \(.+\): loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$' }).Count -lt 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$' -or $_ -cmatch '^  IPv[46]: established TCP sample unavailable$' }).Count -ne 2 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Inventory (TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\):' }).Count -ne 11) {
        throw 'Packaged client check missing remote inventory aggregate rows'
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$' }).Count -ne 2) { throw 'Client check missing controller identity aggregates' }
    foreach ($expectedRow in @(
        "checkout=$head", "tree=$tree", "gui_sha256=$exeHash", "cli_sha256=$cliHash",
        'package_metadata_hashes=matched; publisher authenticity not established',
        '  Privacy event monitoring: inactive. Screen recording and keyboard interception coverage unknown.'
    )) {
        if ($clientReport -cnotcontains $expectedRow) { throw 'Client check missing expected provenance or limitation' }
    }
    if (@($clientReport | Where-Object { $_ -cmatch '^  (TermService|LanmanServer|RemoteRegistry|WinRM|Winmgmt) service \(sample\):' }).Count -ne 5 -or
        @($clientReport | Where-Object { $_ -cmatch '^  Microsoft-Windows-.+ channel \(sample\):' }).Count -ne 4 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): \d+ \| subscription open$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  .+ \((6|91|5858|1149|21|23|24|25)\): (?:[0-7]|8\+)$' }).Count -ne 8 -or
        @($clientReport | Where-Object { $_ -cmatch '^  live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ observations=\d+ rejected=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$' }).Count -ne 1 -or
        @($clientReport | Where-Object { $_ -cmatch '^  SMB server session entries \(sampled state\): \d+$' }).Count -ne 1) {
        throw 'Client check missing expected aggregate rows'
    }
    Write-Output 'Extracted client check: eleven completed existing probes plus ConsentStore and remote inventory aggregate contracts, provenance and coverage limitations verified.'
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TrivzorIconGate {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint ExtractIconExW(string path, int index, IntPtr large, IntPtr small, uint count);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ExtractIconExW(string path, int index, IntPtr large, out IntPtr small, uint count);
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern bool DestroyIcon(IntPtr icon);
    public static bool HasIconResource(string path, int id) {
        IntPtr icon = IntPtr.Zero;
        try {
            return ExtractIconExW(path, -id, IntPtr.Zero, out icon, 1) == 1 && icon != IntPtr.Zero;
        } finally {
            if (icon != IntPtr.Zero) DestroyIcon(icon);
        }
    }
    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern UIntPtr GetClassLongPtrW(IntPtr hwnd, int index);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern ushort GetUserDefaultUILanguage();
}
'@
    if ([TrivzorIconGate]::ExtractIconExW($unpackedExe, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -ne 2) {
        throw 'Packaged executable does not contain exactly two icon groups'
    }
    foreach ($binary in @($unpackedExe, $unpackedCli)) {
        if (-not [TrivzorIconGate]::HasIconResource($binary, 101) -or
            -not [TrivzorIconGate]::HasIconResource($binary, 102)) {
            throw 'Cannot extract primary or degraded tray resource by ID'
        }
    }
    Write-Output 'Extracted GUI and CLI: primary and degraded tray icon resources verified.'
    # Launch the exact extracted GUI executable, verify its own visible
    # native window, then request ordinary close and require exit code zero.
    # This is a disposable CI process; forced cleanup is a failure, not PASS.
    $englishTitle = 'Trivzor | Activity and coverage (M0)'
    $russianTitle = 'Trivzor | Активность и покрытие (M0)'
    $defaultTitle = if (([TrivzorIconGate]::GetUserDefaultUILanguage() -band 0x3ff) -eq 0x19) { $russianTitle } else { $englishTitle }
    foreach ($case in @(
        @{ Argument = $null; Title = $defaultTitle },
        @{ Argument = '--lang=ru'; Title = $russianTitle }
    )) {
        $launch = @{ FilePath = $unpackedExe; WorkingDirectory = $unpack; PassThru = $true }
        if ($case.Argument) { $launch.ArgumentList = @($case.Argument) }
        $process = Start-Process @launch
        try {
            $deadline = [Diagnostics.Stopwatch]::StartNew()
            $ready = $false
            while ($deadline.Elapsed.TotalSeconds -lt 15) {
                $process.Refresh()
                if ($process.HasExited) { throw 'Packaged GUI exited before launch acceptance' }
                if ($process.MainWindowHandle -ne [IntPtr]::Zero -and
                    $process.MainWindowTitle -eq $case.Title) {
                    $ready = $true
                    break
                }
                Start-Sleep -Milliseconds 100
            }
            if (-not $ready) { throw 'Packaged native GUI window not observed on hosted desktop' }
            if ([TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -14).ToUInt64() -eq 0 -or
                [TrivzorIconGate]::GetClassLongPtrW($process.MainWindowHandle, -34).ToUInt64() -eq 0) {
                throw 'Packaged window lacks native large or small icon'
            }
            Write-Output 'Extracted GUI: both embedded icon groups and native class icons verified.'
            if (-not $process.CloseMainWindow()) { throw 'Packaged GUI rejected normal close request' }
            if (-not $process.WaitForExit(10000)) { throw 'Packaged GUI did not exit after normal close' }
            if ($process.ExitCode -ne 0) { throw 'Packaged GUI returned a nonzero exit code' }
            Write-Output 'Extracted release-mode executable: native window observed; normal close exit 0.'
        } finally {
            if (-not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Failed to clean up owned CI test process' }
            }
            $process.Dispose()
        }
    }
    Write-Output 'Extracted GUI: Windows UI-language default and explicit Russian launch verified.'
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $zipName" | Set-Content -LiteralPath (Join-Path $output.FullName 'SHA256SUMS.txt') -Encoding utf8
    Write-Output "CI package verified: $zipName SHA256=$hash, checkout=$head, tree=$tree, unsigned"
} finally {
    Pop-Location
}
