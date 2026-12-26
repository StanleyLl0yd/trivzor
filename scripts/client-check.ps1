# Read-only portable client acceptance. No automatic elevation or remote actions.
param(
    [switch]$SelfTest,
    [ValidateSet('camera','microphone')][string]$DeviceControl,
    [switch]$RemoteControl,
    [switch]$InventoryCompare,
    [string]$PackageDirectory = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-AggregateShape {
    param([string]$ProbeName, [string[]]$Rows, [int]$RequiredRows)
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $fixedRows = 0
    foreach ($line in $Rows) {
        $optional = $false
        if ($ProbeName -ceq 'snapshot') {
            if ($line.StartsWith('examined=', [StringComparison]::Ordinal)) {
                $key = 'examined'
            } elseif ($line.StartsWith('ignored=', [StringComparison]::Ordinal)) {
                $key = 'ignored'
            } else {
                $countIndex = $line.LastIndexOf(' count=', [StringComparison]::Ordinal)
                if ($countIndex -lt 0) { return $false }
                $key = $line.Substring(0, $countIndex)
                $optional = $true
            }
        } elseif ($ProbeName -ceq 'remote-inventory' -and
            ($line -cmatch '^IPv[46]: (?:listener|established TCP) sample unavailable$' -or
                $line -ceq 'Process name sample unavailable.')) {
            return $false
        } elseif ($line.Contains(': ')) {
            $key = $line.Substring(0, $line.IndexOf(': ', [StringComparison]::Ordinal))
        } else {
            $key = $ProbeName
        }
        if (-not $keys.Add($key)) { return $false }
        if (-not $optional) { $fixedRows++ }
    }
    if ($ProbeName -ceq 'snapshot' -and
        (-not $keys.Contains('examined') -or -not $keys.Contains('ignored'))) { return $false }
    return ($fixedRows -eq $RequiredRows)
}

function Get-DeviceAggregate {
    param([string]$Device, [string[]]$Rows)
    if (-not (Test-AggregateShape 'consent-health' $Rows 2)) { return }
    $pattern = "^$($Device): state=sampled open_records=(\d{1,9}) ended_records=(\d{1,9}) invalid=0$"
    foreach ($row in $Rows) {
        if ($row -cmatch $pattern) {
            return [pscustomobject]@{ Open = [int]$Matches[1]; Ended = [int]$Matches[2] }
        }
    }
}

function Get-DeviceControlOutcome {
    param([object[]]$Samples)
    if ($Samples.Count -ne 6 -or $null -in $Samples) { return 'inconclusive' }
    # Two stable aggregate samples per phase. A matching transition may be
    # caused by another app; the selected app's row still needs local review.
    for ($i = 0; $i -lt 6; $i += 2) {
        if ($Samples[$i].Open -ne $Samples[$i + 1].Open -or
            $Samples[$i].Ended -ne $Samples[$i + 1].Ended) { return 'inconclusive' }
    }
    $before = $Samples[0]
    $during = $Samples[2]
    $after = $Samples[4]
    if ($during.Open -eq ($before.Open + 1) -and $after.Open -eq $before.Open -and
        (($during.Ended -eq $before.Ended -and $after.Ended -eq ($before.Ended + 1)) -or
        ($during.Ended -eq ($before.Ended - 1) -and $after.Ended -eq $before.Ended))) {
        return 'consistent'
    }
    return 'inconclusive'
}

function Get-RemoteControlSample {
    param([string[]]$Rows)
    if (-not (Test-AggregateShape 'sessions' $Rows 2)) { return }
    foreach ($row in $Rows) {
        if ($row -cmatch '^Current session Windows remote control: (reported|not_reported|unknown)$') {
            return $Matches[1]
        }
    }
}

function Get-RemoteControlOutcome {
    param([object[]]$Samples)
    # A zero metric does not establish absence or availability.
    if ($Samples.Count -eq 6 -and
        $Samples[0] -ceq 'not_reported' -and $Samples[1] -ceq 'not_reported' -and
        $Samples[2] -ceq 'reported' -and $Samples[3] -ceq 'reported' -and
        $Samples[4] -ceq 'not_reported' -and $Samples[5] -ceq 'not_reported') {
        return 'consistent'
    }
    return 'inconclusive'
}

function Compare-InventoryAggregate {
    param([string]$Key, $Before, $After, [string[]]$Rows)
    if ($null -eq $Before -or $null -eq $After -or
        -not $Before.Contains($Key) -or -not $After.Contains($Key) -or $null -eq $Rows -or $Rows.Count -eq 0) { return 'unavailable' }
    $nativeRows = @($Rows | Where-Object { $_.StartsWith($Key, [StringComparison]::Ordinal) })
    if ($nativeRows.Count -ne 1) { return 'unavailable' }
    $value = $nativeRows[0].Substring($Key.Length)
    $pattern = if ($Key.Contains('established (sampled peer scope)')) {
        '^loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$'
    } else {
        '^loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$'
    }
    if ($value -cnotmatch $pattern) { return 'unavailable' }
    if ($Before[$Key] -cne $After[$Key]) { return 'changed' }
    if ($value -ceq $After[$Key]) { return 'matched' }
    return 'mismatched'
}

if (@($DeviceControl, $RemoteControl, $InventoryCompare).Where({ $_ }).Count -gt 1) {
    throw 'Choose one controlled check at a time.'
}

if ($SelfTest) {
    # Synthetic allowlisted rows only; no package access or diagnostic launches.
    $camera = 'camera: state=sampled open_records=0 ended_records=1 invalid=0'
    $microphone = 'microphone: state=missing open_records=0 ended_records=0 invalid=0'
    if (-not (Test-AggregateShape 'consent-health' @($camera, $microphone) 2)) {
        throw 'Aggregate self-test: valid distinct identities rejected'
    }
    if (Test-AggregateShape 'consent-health' @($camera, $camera.Replace('ended_records=1', 'ended_records=2')) 2) {
        throw 'Aggregate self-test: duplicate identity accepted'
    }
    if (Test-AggregateShape 'consent-health' @($camera, $microphone, $camera) 2) {
        throw 'Aggregate self-test: extra duplicate accepted'
    }
    $summary = 'examined=2 observations=0 rejected=1 limit=128'
    $reason = 'rejected event=4625 version=0 reason=invalid count=1'
    if (-not (Test-AggregateShape 'snapshot' @($summary, 'ignored=1', $reason) 2)) {
        throw 'Aggregate self-test: valid optional rejection row rejected'
    }
    if (Test-AggregateShape 'snapshot' @($summary, $reason) 2) {
        throw 'Aggregate self-test: missing summary accepted'
    }
    if (Test-AggregateShape 'snapshot' @($summary, 'ignored=1', $reason, $reason.Replace('count=1', 'count=2')) 2) {
        throw 'Aggregate self-test: duplicate rejection identity accepted'
    }
    if (Test-AggregateShape 'remote-inventory' @('IPv4: listener sample unavailable') 1) {
        throw 'Aggregate self-test: unavailable inventory accepted'
    }
    $sessionCounts = 'examined=1 active_rdp=0 active_console=1 disconnected_rdp=0 other=0 unknown=0 limit=64'
    $remoteControlRow = 'Current session Windows remote control: not_reported'
    if (-not (Test-AggregateShape 'sessions' @($sessionCounts, $remoteControlRow) 2)) {
        throw 'Aggregate self-test: distinct session rows rejected'
    }
    if (Test-AggregateShape 'sessions' @($sessionCounts) 2) { throw 'Aggregate self-test: missing remote-control row accepted' }
    if (Test-AggregateShape 'sessions' @($remoteControlRow, $remoteControlRow.Replace('not_reported', 'reported')) 2) {
        throw 'Aggregate self-test: duplicate remote-control row accepted'
    }
    if (Test-AggregateShape 'sessions' @() 2) { throw 'Aggregate self-test: empty report accepted' }
    # Reuse the production aggregate parser for controlled transition tests.
    $before = Get-DeviceAggregate 'camera' @($camera, $microphone)
    $during = Get-DeviceAggregate 'camera' @($camera.Replace('open_records=0 ended_records=1', 'open_records=1 ended_records=0'), $microphone)
    $newDuring = Get-DeviceAggregate 'camera' @($camera.Replace('open_records=0', 'open_records=1'), $microphone)
    $newAfter = Get-DeviceAggregate 'camera' @($camera.Replace('ended_records=1', 'ended_records=2'), $microphone)
    if ((Get-DeviceControlOutcome @($before,$before,$during,$during,$before,$before)) -cne 'consistent' -or
        (Get-DeviceControlOutcome @($before,$before,$newDuring,$newDuring,$newAfter,$newAfter)) -cne 'consistent') {
        throw 'Device control self-test: valid transitions rejected'
    }
    if ((Get-DeviceControlOutcome @($before,$before,$before,$before,$before,$before)) -cne 'inconclusive' -or
        (Get-DeviceControlOutcome @($before,$during,$during,$during,$before,$before)) -cne 'inconclusive' -or
        (Get-DeviceControlOutcome @($before,$before,$during,$during,$during,$during)) -cne 'inconclusive' -or
        (Get-DeviceControlOutcome @($before,$before,$null,$during,$before,$before)) -cne 'inconclusive' -or
        (Get-DeviceControlOutcome @($before,$before)) -cne 'inconclusive' -or
        $null -ne (Get-DeviceAggregate 'microphone' @($camera, $microphone)) -or
        $null -ne (Get-DeviceAggregate 'camera' @($camera.Replace('invalid=0', 'invalid=1'), $microphone)) -or
        $null -ne (Get-DeviceAggregate 'camera' @($camera.Replace('state=sampled', 'state=partial'), $microphone)) -or
        $null -ne (Get-DeviceAggregate 'camera' @($camera, $camera))) {
        throw 'Device control self-test: incomplete or ambiguous evidence accepted'
    }
    $notReported = Get-RemoteControlSample @($sessionCounts, $remoteControlRow)
    $reported = Get-RemoteControlSample @($sessionCounts, $remoteControlRow.Replace('not_reported', 'reported'))
    $unknown = Get-RemoteControlSample @($sessionCounts, $remoteControlRow.Replace('not_reported', 'unknown'))
    if ((Get-RemoteControlOutcome @($notReported,$notReported,$reported,$reported,$notReported,$notReported)) -cne 'consistent' -or
        (Get-RemoteControlOutcome @($notReported,$notReported,$notReported,$notReported,$notReported,$notReported)) -cne 'inconclusive' -or
        (Get-RemoteControlOutcome @($reported,$reported,$reported,$reported,$reported,$reported)) -cne 'inconclusive' -or
        (Get-RemoteControlOutcome @($notReported,$notReported,$reported,$unknown,$notReported,$notReported)) -cne 'inconclusive' -or
        (Get-RemoteControlOutcome @($notReported,$reported,$reported,$reported,$notReported,$notReported)) -cne 'inconclusive' -or
        (Get-RemoteControlOutcome @($notReported,$notReported,$reported,$reported,$reported,$reported)) -cne 'inconclusive' -or
        (Get-RemoteControlOutcome @($notReported,$notReported,$null,$reported,$notReported,$notReported)) -cne 'inconclusive' -or
        $null -ne (Get-RemoteControlSample @($sessionCounts)) -or
        $null -ne (Get-RemoteControlSample @($remoteControlRow, $remoteControlRow))) {
        throw 'Remote control self-test: transition or incomplete evidence classification failed'
    }
    $key = 'IPv4 TCP 445 (SMB): '
    $zero = 'loopback=0 wildcard=0 other=0 unknown_owner=0'
    $one = 'loopback=0 wildcard=1 other=0 unknown_owner=0'
    $before = @{ $key = $zero }
    $after = @{ $key = $one }
    if ((Compare-InventoryAggregate $key $before $before @("$key$zero")) -cne 'matched' -or
        (Compare-InventoryAggregate $key $before $before @("$key$one")) -cne 'mismatched' -or
        (Compare-InventoryAggregate $key $before $after @("$key$one")) -cne 'changed' -or
        (Compare-InventoryAggregate $key $null $before @("$key$zero")) -cne 'unavailable' -or
        (Compare-InventoryAggregate $key $before $before @()) -cne 'unavailable' -or
        (Compare-InventoryAggregate $key $before $before @("$key$zero", "$key$one")) -cne 'unavailable' -or
        (Compare-InventoryAggregate $key $before $before @("$key malformed")) -cne 'unavailable') {
        throw 'Inventory comparison self-test: stable, changed or unavailable classification failed'
    }
    Write-Output 'Client aggregate report self-test passed.'
    return
}

try {
    $package = Get-Item -LiteralPath $PackageDirectory
    if (-not $package.PSIsContainer -or $package.PSProvider.Name -cne 'FileSystem') { throw 'Invalid package directory' }
    $build = Join-Path $package.FullName 'BUILD.txt'
    $gui = Join-Path $package.FullName 'trivzor.exe'
    $cli = Join-Path $package.FullName 'trivzor-cli.exe'
    if ((Get-Item -LiteralPath $build).Length -gt 16384) { throw 'Invalid build metadata size' }
    $lines = @(Get-Content -LiteralPath $build)
    $metadata = @{}
    foreach ($key in @('version','checkout','tree','executable_sha256','cli_sha256')) {
        $row = @($lines | Where-Object { $_.StartsWith("$key=", [StringComparison]::Ordinal) })
        if ($row.Count -ne 1) { throw 'Missing or duplicate build metadata' }
        $metadata[$key] = $row[0].Substring($key.Length + 1)
    }
    if ($metadata.version -cnotmatch '^\d+\.\d+\.\d+$' -or
        $metadata.checkout -cnotmatch '^[a-f0-9]{40}$' -or $metadata.tree -cnotmatch '^[a-f0-9]{40}$' -or
        $metadata.executable_sha256 -cnotmatch '^[a-f0-9]{64}$' -or $metadata.cli_sha256 -cnotmatch '^[a-f0-9]{64}$' -or
        (Get-FileHash -LiteralPath $gui -Algorithm SHA256).Hash.ToLowerInvariant() -cne $metadata.executable_sha256 -or
        (Get-FileHash -LiteralPath $cli -Algorithm SHA256).Hash.ToLowerInvariant() -cne $metadata.cli_sha256) {
        throw 'Package integrity mismatch'
    }
} catch {
    throw 'Client check refused: package files or build metadata missing or inconsistent.'
}

Write-Output 'Trivzor portable client check; read-only; no coverage guarantee'
Write-Output "version=$($metadata.version)"
Write-Output "checkout=$($metadata.checkout)"
Write-Output "tree=$($metadata.tree)"
Write-Output "gui_sha256=$($metadata.executable_sha256)"
Write-Output "cli_sha256=$($metadata.cli_sha256)"
Write-Output 'package_metadata_hashes=matched; publisher authenticity not established'
$osBuild = 'unknown'
try {
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $number = [string](Get-ItemPropertyValue -LiteralPath $key -Name CurrentBuildNumber)
    $revision = [string](Get-ItemPropertyValue -LiteralPath $key -Name UBR)
    if ($number -cmatch '^\d{1,8}$' -and $revision -cmatch '^\d{1,8}$') { $osBuild = "$number.$revision" }
} catch {}
Write-Output "windows_build=$osBuild"
Write-Output "os_64bit=$([Environment]::Is64BitOperatingSystem)"
$admin = 'unknown'
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $admin = [string]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } finally { $identity.Dispose() }
} catch {}
Write-Output "admin_group_enabled=$admin"

$state = '(?:running|stopped|start pending|stop pending|paused|pause pending|continue pending|enabled|disabled|not installed \(Win32 1060\)|not found \(Win32 15007\)|unavailable \(Win32 -?\d+\)|unknown \(invalid response\)|unknown state \(\d+\))'
$privacy = '^DXGI (?:lifecycle|frame) manifest: (?:available \(2 descriptors; keyword 0x[a-f0-9]{16}\)|unavailable \(Win32 -?\d+\)|missing, unsupported or invalid)\.$'
$registration = '^Win32k registration header and scalar metadata: (?:available \(2 descriptors; keyword 0x0000000000000400\)|unavailable \(Win32 -?\d+\)|missing, unsupported or invalid)\.$'
$controller = '^ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$'
$kinds = '(?:RCM authentication record \(1149\)|LSM session (?:logon record \(21\)|logoff record \(23\)|disconnect record \(24\)|reconnect record \(25\))|WinRM client session creation record \(6\)|WinRM server shell creation record \(91\)|WMI operation error record \(5858\))'
$history = "^$($kinds): (?:[0-7]|8\+|unavailable \(Win32 -?\d+\)|unknown \(invalid response\)|unknown \(sample deadline\))$"
$live = "^$($kinds): \d+ \| (?:subscription open|not open|unavailable/interrupted(?: \(Win32 \d+\))?; reopen app)$"
$probes = @(
    @{ Name = 'health'; Args = 'health'; Patterns = @("^(?:Event Log service|Security channel) \(sample\): $state$", '^(?:Logon|Other Logon/Logoff Events|File Share|Detailed File Share): (?:success enabled; failure not enabled|failure enabled; success not enabled|success and failure enabled|no auditing configured|zero flags; effective policy unknown|unknown flags \(0x[a-f0-9]{8}\)|unavailable \(Win32 -?\d+\)|unknown \(invalid policy response\))$', $privacy, $registration, $controller) },
    @{ Name = 'admin-health'; Args = 'admin-health'; Patterns = @("^(?:TermService|LanmanServer|RemoteRegistry|WinRM|Winmgmt) service \(sample\): $state$", "^Microsoft-Windows-(?:TerminalServices-RemoteConnectionManager|TerminalServices-LocalSessionManager|WinRM|WMI-Activity)/Operational channel \(sample\): $state$") },
    @{ Name = 'remote-inventory'; Args = 'remote-inventory'; Patterns = @('^IPv[46] TCP (22|445|3389|5985|5986) \((?:SSH|SMB|RDP|WinRM HTTP|WinRM HTTPS)\): loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$', '^IPv[46]: listener sample unavailable$', '^IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$', '^IPv[46]: established TCP sample unavailable$', '^IPv[46] TCP non-loopback owner recheck \(bounded\): (?:selected=[0-8] live=[0-8] unresolved=[0-8] capped=[01] same_session=[0-8] other_session=[0-8] session_unknown=[0-8]|unavailable)$', '^(?:AnyDesk|RustDesk|TeamViewer|Chrome Remote Desktop|Quick Assist|VNC|OpenSSH server): process name matches=\d+$', '^Process name sample unavailable\.$', "^Inventory (?:TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\): (?:$state|service name not found \(Win32 1060\))$") },
    @{ Name = 'consent-health'; Args = 'consent-health'; Patterns = @('^(camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$') },
    @{ Name = 'privacy-health'; Args = 'privacy-health'; Patterns = @($privacy, $registration, $controller, '^Screen capture methods: DXGI inactive; Windows Graphics Capture and GDI unsupported\.$', '^Privacy event monitoring: inactive\. Screen recording and keyboard interception coverage unknown\.$') },
    @{ Name = 'sessions'; Args = 'sessions'; Patterns = @('^examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$', '^Current session Windows remote control: (?:reported|not_reported|unknown)$') },
    @{ Name = 'smb-sessions'; Args = 'smb-sessions'; Patterns = @('^SMB server session entries \(sampled state\): (?:\d+|at least \d+ \(partial; more entries may exist\))$') },
    @{ Name = 'sessions-history'; Args = 'sessions-history'; Patterns = @($history) },
    @{ Name = 'admin-history'; Args = 'admin-history'; Patterns = @($history) },
    @{ Name = 'snapshot'; Args = 'snapshot --counts-only'; Patterns = @('^examined=\d+ observations=\d+ rejected=\d+ limit=\d+$', '^ignored=\d+$', '^rejected event=(?:\d+|unknown) version=(?:\d+|unknown) reason=[a-z_-]+ count=\d+$') },
    @{ Name = 'security-watch'; Args = 'watch 3 --counts-only'; Patterns = @('^live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$') },
    @{ Name = 'sessions-watch'; Args = 'sessions-watch 3'; Patterns = @($live) },
    @{ Name = 'admin-watch'; Args = 'admin-watch 3'; Patterns = @($live) }
)
function Invoke-ClientProbe {
    param([hashtable]$Probe)
    $process = [Diagnostics.Process]::new()
    $started = $false
    try {
        $process.StartInfo.FileName = $cli
        $process.StartInfo.Arguments = '--lang=en ' + $probe.Args
        $process.StartInfo.WorkingDirectory = $package.FullName
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        $started = $process.Start()
        if (-not $started) { throw 'Cannot start probe' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(20000) -or
            -not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr), 2000)) {
            return [pscustomobject]@{ Result = 'timeout'; ExitCode = $null; Rows = @(); ShapeValid = $false }
        }
        # Only exact allowlisted aggregate rows; never forward raw stderr,
        # record IDs, raw XML, paths, account names or unexpected stdout.
        $rows = @()
        if ($stdout.Result.Length -le 65536) {
            foreach ($line in ($stdout.Result -split '\r?\n')) {
                if ($line.Length -gt 256) { continue }
                foreach ($pattern in $probe.Patterns) {
                    if ($line -cmatch $pattern) {
                        $rows += $line
                        break
                    }
                }
            }
        }
        $minimumRows = switch ($probe.Name) {
            'health' { 10 }
            'admin-health' { 9 }
            'privacy-health' { 6 }
            'consent-health' { 2 }
            'remote-inventory' { 32 }
            'sessions' { 2 }
            'sessions-history' { 5 }
            'admin-history' { 3 }
            'snapshot' { 2 }
            'sessions-watch' { 5 }
            'admin-watch' { 3 }
            default { 1 }
        }
        $shapeValid = Test-AggregateShape $probe.Name $rows $minimumRows
        $result = if ($process.ExitCode -eq 0 -and $shapeValid) { 'completed' } else { 'incomplete' }
        return [pscustomobject]@{ Result = $result; ExitCode = $process.ExitCode; Rows = $rows; ShapeValid = $shapeValid }
    } catch {
        return [pscustomobject]@{ Result = 'unavailable'; ExitCode = $null; Rows = @(); ShapeValid = $false }
    } finally {
        if ($started -and -not $process.HasExited) {
            try {
                # Only this directly spawned diagnostic, never another process.
                $process.Kill()
                if (-not $process.WaitForExit(5000)) { throw 'Owned probe cleanup timed out' }
            } catch { throw 'Client check could not clean up its own diagnostic process.' }
        }
        $process.Dispose()
    }
}
if ($InventoryCompare) {
    try { . (Join-Path $PSScriptRoot 'inventory-netstat.ps1') }
    catch { throw 'Inventory comparison helper unavailable.' }
    $before = @{}
    $after = @{}
    foreach ($family in @('IPv4','IPv6')) {
        try { $before[$family] = Get-NetstatOracle -OnlyFamily $family -StrictState }
        catch { $before[$family] = $null }
    }
    $probe = $probes | Where-Object { $_.Name -ceq 'remote-inventory' }
    $report = Invoke-ClientProbe $probe
    foreach ($family in @('IPv4','IPv6')) {
        try { $after[$family] = Get-NetstatOracle -OnlyFamily $family -StrictState }
        catch { $after[$family] = $null }
    }
    $rows = if ($report.ExitCode -in @(0,1)) { @($report.Rows) } else { @() }
    foreach ($family in @('IPv4','IPv6')) {
        foreach ($scope in @('listeners','established')) {
            $keys = if ($scope -ceq 'listeners') {
                @("$family TCP 22 (SSH): ", "$family TCP 445 (SMB): ", "$family TCP 3389 (RDP): ",
                    "$family TCP 5985 (WinRM HTTP): ", "$family TCP 5986 (WinRM HTTPS): ")
            } else { @("$family TCP established (sampled peer scope): ") }
            $counts = @{ matched = 0; changed = 0; mismatched = 0; unavailable = 0 }
            foreach ($key in $keys) {
                $outcome = Compare-InventoryAggregate $key $before[$family] $after[$family] $rows
                $counts[$outcome]++
            }
            Write-Output "inventory_oracle=netstat family=$family scope=$scope matched=$($counts.matched) changed=$($counts.changed) mismatched=$($counts.mismatched) unavailable=$($counts.unavailable)"
        }
    }
    Write-Output 'No generated connections; differing, changing or unavailable samples are not matches. Not remote-control or network-reachability evidence.'
    return
}

if ($DeviceControl -or $RemoteControl) {
    if ($RemoteControl) {
        $probe = $probes | Where-Object { $_.Name -ceq 'sessions' }
        $control = 'remote_control'
        Write-Output 'Only use an already authorized Terminal Services shadowing workflow on an owned client; no connection or settings change is generated.'
        $phases = @(
            @{ Name = 'idle'; Prompt = 'Confirm independently that the selected local session is not shadowed, then press Enter' },
            @{ Name = 'during'; Prompt = 'Only when authorized shadowing is independently confirmed active, keep it active and press Enter (otherwise cancel)' },
            @{ Name = 'after'; Prompt = 'When authorized shadowing has independently ended, press Enter' }
        )
    } else {
        $DeviceControl = $DeviceControl.ToLowerInvariant()
        $probe = $probes | Where-Object { $_.Name -ceq 'consent-health' }
        $control = $DeviceControl
        $phases = @(
            @{ Name = 'idle'; Prompt = 'Close the selected permitted test app; wait 20 seconds before pressing Enter' },
            @{ Name = 'during'; Prompt = "Manually start permitted local $DeviceControl use without recording; keep it active and press Enter" },
            @{ Name = 'after'; Prompt = 'Stop device use, close the app and wait 20 seconds before pressing Enter' }
        )
    }
    $samples = @()
    foreach ($phase in $phases) {
        $null = Read-Host $phase.Prompt
        for ($i = 0; $i -lt 2; $i++) {
            if ($i -eq 1) { Start-Sleep -Seconds 2 }
            $report = Invoke-ClientProbe $probe
            $sample = $null
            if ($report.ShapeValid) {
                if ($RemoteControl -and $report.ExitCode -eq 0) {
                    $sample = Get-RemoteControlSample $report.Rows
                } elseif (-not $RemoteControl -and $report.ExitCode -in @(0,1)) {
                    $sample = Get-DeviceAggregate $DeviceControl $report.Rows
                }
            }
            $samples += ,$sample
            $status = if ($null -eq $sample) { 'inconclusive' } elseif ($RemoteControl) { $sample } else { 'sampled' }
            Write-Output "control=$control phase=$($phase.Name) sample=$($i + 1) result=$status"
        }
    }
    if ($RemoteControl) {
        $outcome = Get-RemoteControlOutcome $samples
        Write-Output "control=$control indication_transition=$outcome"
        Write-Output 'Independent shadowing confirmation still required; zero is not proof of absence and other methods remain unknown.'
    } else {
        $outcome = Get-DeviceControlOutcome $samples
        Write-Output "device=$DeviceControl aggregate_transition=$outcome"
        Write-Output 'Local selected-app row and independent device-use checks still required; no usage or coverage claim.'
    }
    return
}

foreach ($probe in $probes) {
    $report = Invoke-ClientProbe $probe
    if ($null -eq $report.ExitCode) {
        Write-Output "probe=$($probe.Name) result=$($report.Result)"
    } else {
        Write-Output "probe=$($probe.Name) result=$($report.Result) exit=$($report.ExitCode)"
        foreach ($row in $report.Rows) { Write-Output "  $row" }
    }
}
Write-Output 'No generated remote actions; zero observations or completed probes do not establish coverage.'
