# Read-only portable client acceptance. No automatic elevation or remote actions.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$build = Join-Path $PSScriptRoot 'BUILD.txt'
$gui = Join-Path $PSScriptRoot 'trivzor.exe'
$cli = Join-Path $PSScriptRoot 'trivzor-cli.exe'
try {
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
$controller = '^ETW default controller identity: (?:present|absent|unknown)\. Authorization not tested\.$'
$kinds = '(?:RCM authentication record \(1149\)|LSM session (?:logon record \(21\)|logoff record \(23\)|disconnect record \(24\)|reconnect record \(25\))|WinRM client session creation record \(6\)|WinRM server shell creation record \(91\)|WMI operation error record \(5858\))'
$history = "^$($kinds): (?:[0-7]|8\+|unavailable \(Win32 -?\d+\)|unknown \(invalid response\)|unknown \(sample deadline\))$"
$live = "^$($kinds): \d+ \| (?:subscription open|not open|unavailable/interrupted(?: \(Win32 \d+\))?; reopen app)$"
$probes = @(
    @{ Name = 'health'; Args = 'health'; Patterns = @("^(?:Event Log service|Security channel) \(sample\): $state$", '^(?:Logon|Other Logon/Logoff Events|File Share|Detailed File Share): (?:success enabled; failure not enabled|failure enabled; success not enabled|success and failure enabled|no auditing configured|zero flags; effective policy unknown|unknown flags \(0x[a-f0-9]{8}\)|unavailable \(Win32 -?\d+\)|unknown \(invalid policy response\))$', $privacy, $controller) },
    @{ Name = 'admin-health'; Args = 'admin-health'; Patterns = @("^(?:TermService|LanmanServer|RemoteRegistry|WinRM|Winmgmt) service \(sample\): $state$", "^Microsoft-Windows-(?:TerminalServices-RemoteConnectionManager|TerminalServices-LocalSessionManager|WinRM|WMI-Activity)/Operational channel \(sample\): $state$") },
    @{ Name = 'remote-inventory'; Args = 'remote-inventory'; Patterns = @('^IPv[46] TCP (22|445|3389|5985|5986) \((?:SSH|SMB|RDP|WinRM HTTP|WinRM HTTPS)\): loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$', '^IPv[46]: listener sample unavailable$', '^IPv[46] TCP established \(sampled peer scope\): loopback=\d+ non_loopback=\d+ unknown_peer=\d+ unknown_owner=\d+$', '^IPv[46]: established TCP sample unavailable '^(?:AnyDesk|RustDesk|TeamViewer|Chrome Remote Desktop|Quick Assist|VNC|OpenSSH server): process name matches=\d+$', '^Process name sample unavailable\.$', "^Inventory (?:TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\): (?:$state|service name not found \(Win32 1060\))$") },
    @{ Name = 'consent-health'; Args = 'consent-health'; Patterns = @('^(camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$') },
    @{ Name = 'privacy-health'; Args = 'privacy-health'; Patterns = @($privacy, $controller, '^Privacy event monitoring: inactive\. Screen recording and keyboard interception coverage unknown\.$') },
    @{ Name = 'sessions'; Args = 'sessions'; Patterns = @('^examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$') },
    @{ Name = 'smb-sessions'; Args = 'smb-sessions'; Patterns = @('^SMB server session entries \(sampled state\): (?:\d+|at least \d+ \(partial; more entries may exist\))$') },
    @{ Name = 'sessions-history'; Args = 'sessions-history'; Patterns = @($history) },
    @{ Name = 'admin-history'; Args = 'admin-history'; Patterns = @($history) },
    @{ Name = 'snapshot'; Args = 'snapshot --counts-only'; Patterns = @('^examined=\d+ observations=\d+ rejected=\d+ limit=\d+$', '^ignored=\d+$', '^rejected event=(?:\d+|unknown) version=(?:\d+|unknown) reason=[a-z_-]+ count=\d+$') },
    @{ Name = 'security-watch'; Args = 'watch 3 --counts-only'; Patterns = @('^live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$') },
    @{ Name = 'sessions-watch'; Args = 'sessions-watch 3'; Patterns = @($live) },
    @{ Name = 'admin-watch'; Args = 'admin-watch 3'; Patterns = @($live) }
)
foreach ($probe in $probes) {
    $process = [Diagnostics.Process]::new()
    $started = $false
    try {
        $process.StartInfo.FileName = $cli
        $process.StartInfo.Arguments = '--lang=en ' + $probe.Args
        $process.StartInfo.WorkingDirectory = $PSScriptRoot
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
            Write-Output "probe=$($probe.Name) result=timeout"
            continue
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
            'health' { 9 }
            'admin-health' { 9 }
            'privacy-health' { 4 }
            'consent-health' { 2 }
            'remote-inventory' { 32 }
            'sessions-history' { 5 }
            'admin-history' { 3 }
            'snapshot' { 2 }
            'sessions-watch' { 5 }
            'admin-watch' { 3 }
            default { 1 }
        }
        $result = if ($process.ExitCode -eq 0 -and $rows.Count -ge $minimumRows) { 'completed' } else { 'incomplete' }
        Write-Output "probe=$($probe.Name) result=$result exit=$($process.ExitCode)"
        foreach ($row in $rows) { Write-Output "  $row" }
    } catch {
        Write-Output "probe=$($probe.Name) result=unavailable"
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
Write-Output 'No generated remote actions; zero observations or completed probes do not establish coverage.'
, '^IPv[46] TCP non-loopback owner recheck \(bounded\): (?:selected=[0-8] live=[0-8] unresolved=[0-8] capped=[01]|unavailable) '^(?:AnyDesk|RustDesk|TeamViewer|Chrome Remote Desktop|Quick Assist|VNC|OpenSSH server): process name matches=\d+$', '^Process name sample unavailable\.$', "^Inventory (?:TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\): (?:$state|service name not found \(Win32 1060\))$") },
    @{ Name = 'consent-health'; Args = 'consent-health'; Patterns = @('^(camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$') },
    @{ Name = 'privacy-health'; Args = 'privacy-health'; Patterns = @($privacy, $controller, '^Privacy event monitoring: inactive\. Screen recording and keyboard interception coverage unknown\.$') },
    @{ Name = 'sessions'; Args = 'sessions'; Patterns = @('^examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$') },
    @{ Name = 'smb-sessions'; Args = 'smb-sessions'; Patterns = @('^SMB server session entries \(sampled state\): (?:\d+|at least \d+ \(partial; more entries may exist\))$') },
    @{ Name = 'sessions-history'; Args = 'sessions-history'; Patterns = @($history) },
    @{ Name = 'admin-history'; Args = 'admin-history'; Patterns = @($history) },
    @{ Name = 'snapshot'; Args = 'snapshot --counts-only'; Patterns = @('^examined=\d+ observations=\d+ rejected=\d+ limit=\d+$', '^ignored=\d+$', '^rejected event=(?:\d+|unknown) version=(?:\d+|unknown) reason=[a-z_-]+ count=\d+$') },
    @{ Name = 'security-watch'; Args = 'watch 3 --counts-only'; Patterns = @('^live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$') },
    @{ Name = 'sessions-watch'; Args = 'sessions-watch 3'; Patterns = @($live) },
    @{ Name = 'admin-watch'; Args = 'admin-watch 3'; Patterns = @($live) }
)
foreach ($probe in $probes) {
    $process = [Diagnostics.Process]::new()
    $started = $false
    try {
        $process.StartInfo.FileName = $cli
        $process.StartInfo.Arguments = '--lang=en ' + $probe.Args
        $process.StartInfo.WorkingDirectory = $PSScriptRoot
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
            Write-Output "probe=$($probe.Name) result=timeout"
            continue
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
            'health' { 9 }
            'admin-health' { 9 }
            'privacy-health' { 4 }
            'consent-health' { 2 }
            'remote-inventory' { 32 }
            'sessions-history' { 5 }
            'admin-history' { 3 }
            'snapshot' { 2 }
            'sessions-watch' { 5 }
            'admin-watch' { 3 }
            default { 1 }
        }
        $result = if ($process.ExitCode -eq 0 -and $rows.Count -ge $minimumRows) { 'completed' } else { 'incomplete' }
        Write-Output "probe=$($probe.Name) result=$result exit=$($process.ExitCode)"
        foreach ($row in $rows) { Write-Output "  $row" }
    } catch {
        Write-Output "probe=$($probe.Name) result=unavailable"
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
Write-Output 'No generated remote actions; zero observations or completed probes do not establish coverage.'
, '^(?:AnyDesk|RustDesk|TeamViewer|Chrome Remote Desktop|Quick Assist|VNC|OpenSSH server): process name matches=\d+$', '^Process name sample unavailable\.$', "^Inventory (?:TermService|LanmanServer|WinRM|RemoteRegistry|Winmgmt|sshd|AnyDesk|RustDesk|TeamViewer|chromoting|tvnserver) service \(sample\): (?:$state|service name not found \(Win32 1060\))$") },
    @{ Name = 'consent-health'; Args = 'consent-health'; Patterns = @('^(camera|microphone): state=(sampled|missing|partial) open_records=\d+ ended_records=\d+ invalid=\d+$') },
    @{ Name = 'privacy-health'; Args = 'privacy-health'; Patterns = @($privacy, $controller, '^Privacy event monitoring: inactive\. Screen recording and keyboard interception coverage unknown\.$') },
    @{ Name = 'sessions'; Args = 'sessions'; Patterns = @('^examined=\d+ active_rdp=\d+ active_console=\d+ disconnected_rdp=\d+ other=\d+ unknown=\d+ limit=\d+$') },
    @{ Name = 'smb-sessions'; Args = 'smb-sessions'; Patterns = @('^SMB server session entries \(sampled state\): (?:\d+|at least \d+ \(partial; more entries may exist\))$') },
    @{ Name = 'sessions-history'; Args = 'sessions-history'; Patterns = @($history) },
    @{ Name = 'admin-history'; Args = 'admin-history'; Patterns = @($history) },
    @{ Name = 'snapshot'; Args = 'snapshot --counts-only'; Patterns = @('^examined=\d+ observations=\d+ rejected=\d+ limit=\d+$', '^ignored=\d+$', '^rejected event=(?:\d+|unknown) version=(?:\d+|unknown) reason=[a-z_-]+ count=\d+$') },
    @{ Name = 'security-watch'; Args = 'watch 3 --counts-only'; Patterns = @('^live interval ended; examined=\d+ observations=\d+; rejected=\d+; pending at cutoff=\d+; coverage unknown$') },
    @{ Name = 'sessions-watch'; Args = 'sessions-watch 3'; Patterns = @($live) },
    @{ Name = 'admin-watch'; Args = 'admin-watch 3'; Patterns = @($live) }
)
foreach ($probe in $probes) {
    $process = [Diagnostics.Process]::new()
    $started = $false
    try {
        $process.StartInfo.FileName = $cli
        $process.StartInfo.Arguments = '--lang=en ' + $probe.Args
        $process.StartInfo.WorkingDirectory = $PSScriptRoot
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
            Write-Output "probe=$($probe.Name) result=timeout"
            continue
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
            'health' { 9 }
            'admin-health' { 9 }
            'privacy-health' { 4 }
            'consent-health' { 2 }
            'remote-inventory' { 32 }
            'sessions-history' { 5 }
            'admin-history' { 3 }
            'snapshot' { 2 }
            'sessions-watch' { 5 }
            'admin-watch' { 3 }
            default { 1 }
        }
        $result = if ($process.ExitCode -eq 0 -and $rows.Count -ge $minimumRows) { 'completed' } else { 'incomplete' }
        Write-Output "probe=$($probe.Name) result=$result exit=$($process.ExitCode)"
        foreach ($row in $rows) { Write-Output "  $row" }
    } catch {
        Write-Output "probe=$($probe.Name) result=unavailable"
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
Write-Output 'No generated remote actions; zero observations or completed probes do not establish coverage.'
