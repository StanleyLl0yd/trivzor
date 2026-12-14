param([Parameter(Mandatory)][string]$CliPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Hosted read-only fixture only' }
$ports = [ordered]@{ '22' = 'SSH'; '445' = 'SMB'; '3389' = 'RDP'; '5985' = 'WinRM HTTP'; '5986' = 'WinRM HTTPS' }
$services = @('TermService','LanmanServer','WinRM','RemoteRegistry','Winmgmt','sshd','AnyDesk','RustDesk','TeamViewer','chromoting','tvnserver')
$labels = @{
    Running = 'running'; Stopped = 'stopped'; StartPending = 'start pending'
    StopPending = 'stop pending'; Paused = 'paused'; PausePending = 'pause pending'
    ContinuePending = 'continue pending'
}
$tools = [ordered]@{
    'AnyDesk' = @('anydesk')
    'RustDesk' = @('rustdesk')
    'TeamViewer' = @('teamviewer','teamviewer_service','teamviewer_desktop')
    'Chrome Remote Desktop' = @('remoting_host','remoting_desktop')
    'Quick Assist' = @('quickassist')
    'VNC' = @('winvnc','tvnserver','vncserver','vncserverui')
    'OpenSSH server' = @('sshd')
}
# Only the exact hosted cross-interface divergence reproduced in CI 48831075722.
function Test-DocumentedCimDivergence([string]$Key, [string]$Native, [string]$CimBefore, [string]$CimAfter, [string]$NetstatBefore, [string]$NetstatAfter) {
    return ($Key -cin @('IPv4 TCP 445 (SMB): ', 'IPv4 TCP 5985 (WinRM HTTP): ', 'IPv4 TCP 5986 (WinRM HTTPS): ') -and
        $Native -ceq 'loopback=0 wildcard=1 other=0 unknown_owner=0' -and
        $CimBefore -ceq 'loopback=0 wildcard=0 other=0 unknown_owner=0' -and
        $CimAfter -ceq $CimBefore -and
        $NetstatBefore -ceq $Native -and $NetstatAfter -ceq $Native)
}
$zero = 'loopback=0 wildcard=0 other=0 unknown_owner=0'
$one = 'loopback=0 wildcard=1 other=0 unknown_owner=0'
$other = 'loopback=0 wildcard=0 other=1 unknown_owner=0'
foreach ($key in @('IPv4 TCP 445 (SMB): ', 'IPv4 TCP 5985 (WinRM HTTP): ', 'IPv4 TCP 5986 (WinRM HTTPS): ')) {
    if (-not (Test-DocumentedCimDivergence $key $one $zero $zero $one $one) -or
        (Test-DocumentedCimDivergence $key $zero $one $one $zero $zero) -or
        (Test-DocumentedCimDivergence $key $other $zero $zero $other $other) -or
        (Test-DocumentedCimDivergence $key $one $zero $one $one $one) -or
        (Test-DocumentedCimDivergence $key $one $zero $zero $zero $one) -or
        (Test-DocumentedCimDivergence $key $one $zero $zero $one $zero) -or
        (Test-DocumentedCimDivergence $key $one $zero $zero $zero $zero)) {
        throw 'CIM divergence classifier control failed'
    }
}
foreach ($key in @('IPv4 TCP 3389 (RDP): ', 'IPv6 TCP 445 (SMB): ', 'IPv4 TCP 22 (SSH): ')) {
    if (Test-DocumentedCimDivergence $key $one $zero $zero $one $one) {
        throw 'Unexpected CIM divergence classification'
    }
}
Write-Output 'Documented CIM divergence classifier positive and negative controls passed.'
function Get-NetstatOracle {
    $result = [ordered]@{}
    $counts = @{}
    $exe = Join-Path ([Environment]::SystemDirectory) 'netstat.exe'
    foreach ($case in @(@{ Family = 'IPv4'; Protocol = 'tcp' }, @{ Family = 'IPv6'; Protocol = 'tcpv6' })) {
        $family = $case.Family
        $counts["$family TCP established (sampled peer scope): "] = @{ loopback = 0; non_loopback = 0; unknown_peer = 0; unknown_owner = 0 }
        foreach ($port in $ports.Keys) {
            $counts["$family TCP $port ($($ports[$port])): "] = @{ loopback = 0; wildcard = 0; other = 0; unknown_owner = 0 }
        }
        $rows = @(& $exe -ano -p $case.Protocol 2>$null)
        if ($LASTEXITCODE -ne 0 -or $rows.Count -gt 65536) {
            throw 'Netstat listener oracle unavailable or over limit'
        }
        foreach ($line in $rows) {
            if ($line -notmatch '^\s*TCP\s+') { continue }
            if ($line -notmatch '^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$') {
                throw 'Malformed netstat TCP row'
            }
            $endpoint = $Matches[1]
            $remoteEndpoint = $Matches[2]
            $state = $Matches[3]
            $owner = [uint32]$Matches[4]
            if ($state -ceq 'ESTABLISHED') {
                if ($remoteEndpoint -notmatch '^(?:\[([^\]]+)\]|([^:]+)):(\d+)$') {
                    throw 'Malformed netstat remote endpoint'
                }
                $peer = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
                $ip = $null
                if (-not [Net.IPAddress]::TryParse($peer, [ref]$ip)) {
                    throw 'Invalid netstat established peer'
                }
                if (($family -eq 'IPv4' -and $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) -or
                    ($family -eq 'IPv6' -and $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6)) {
                    throw 'Unexpected established peer family'
                }
                if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
                $scope = if ([Net.IPAddress]::IsLoopback($ip)) { 'loopback' }
                    elseif ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) { 'unknown_peer' }
                    else { 'non_loopback' }
                $row = $counts["$family TCP established (sampled peer scope): "]
                $row[$scope]++
                if ($owner -eq 0) { $row.unknown_owner++ }
                continue
            }
            if ($state -cne 'LISTENING') { continue }
            if ($endpoint -notmatch '^(?:\[([^\]]+)\]|([^:]+)):(\d+)$') {
                throw 'Malformed netstat local listener endpoint'
            }
            $address = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            $port = [string]([uint16]$Matches[3])
            if (-not $ports.Contains($port)) { continue }
            $ip = $null
            if (-not [Net.IPAddress]::TryParse($address, [ref]$ip)) {
                throw 'Invalid netstat listener address'
            }
            if (($family -eq 'IPv4' -and $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) -or
                ($family -eq 'IPv6' -and $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6)) {
                throw 'Unexpected netstat listener family'
            }
            if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
            $scope = if ([Net.IPAddress]::IsLoopback($ip)) { 'loopback' }
                elseif ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) { 'wildcard' }
                else { 'other' }
            $row = $counts["$family TCP $port ($($ports[$port])): "]
            $row[$scope]++
            if ($owner -eq 0) { $row.unknown_owner++ }
        }
    }
    foreach ($key in $counts.Keys) {
        $row = $counts[$key]
        $result[$key] = if ($key.Contains('established (sampled peer scope)')) {
            "loopback=$($row.loopback) non_loopback=$($row.non_loopback) unknown_peer=$($row.unknown_peer) unknown_owner=$($row.unknown_owner)"
        } else {
            "loopback=$($row.loopback) wildcard=$($row.wildcard) other=$($row.other) unknown_owner=$($row.unknown_owner)"
        }
    }
    return $result
}
function Get-Oracle {
    $result = [ordered]@{}
    $counts = @{}
    foreach ($family in @('IPv4','IPv6')) {
        foreach ($port in $ports.Keys) {
            $key = "$family TCP $port ($($ports[$port])): "
            $counts[$key] = @{ loopback = 0; wildcard = 0; other = 0; unknown_owner = 0 }
        }
    }
    try {
        $connections = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        if ($connections.Count -gt 65536) { throw 'Oracle listener limit exceeded' }
        foreach ($connection in $connections) {
            $port = [string]$connection.LocalPort
            if (-not $ports.Contains($port)) { continue }
            $ip = $null
            if (-not [Net.IPAddress]::TryParse([string]$connection.LocalAddress, [ref]$ip)) {
                throw 'Invalid oracle address'
            }
            $family = switch ($ip.AddressFamily) {
                InterNetwork { 'IPv4' }
                InterNetworkV6 { 'IPv6' }
                default { throw 'Unknown oracle address family' }
            }
            if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
            $scope = if ([Net.IPAddress]::IsLoopback($ip)) { 'loopback' }
                elseif ($ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) { 'wildcard' }
                else { 'other' }
            $row = $counts["$family TCP $port ($($ports[$port])): "]
            $row[$scope]++
            if ([uint32]$connection.OwningProcess -eq 0) { $row.unknown_owner++ }
        }
        foreach ($key in $counts.Keys) {
            $row = $counts[$key]
            $result[$key] = "loopback=$($row.loopback) wildcard=$($row.wildcard) other=$($row.other) unknown_owner=$($row.unknown_owner)"
        }
    } catch { throw 'Independent listener oracle unavailable or invalid' }
    foreach ($name in $services) {
        try {
            $service = @(Get-Service -Name $name -ErrorAction Stop)
            try {
                if ($service.Count -ne 1 -or $service[0].Name -ne $name) { throw 'Unexpected service identity' }
                $state = $service[0].Status.ToString()
                if (-not $labels.ContainsKey($state)) { throw 'Unknown service state' }
                $result["Inventory $name service (sample): "] = $labels[$state]
            } finally { foreach ($item in $service) { $item.Dispose() } }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName,*') {
                throw 'Independent service oracle unavailable or invalid'
            }
            $result["Inventory $name service (sample): "] = 'service name not found (Win32 1060)'
        }
    }
    $processes = @()
    try {
        $processes = @(Get-Process -ErrorAction Stop)
        if ($processes.Count -gt 4096) { throw 'Oracle process limit exceeded' }
        foreach ($name in $tools.Keys) {
            $count = @($processes | Where-Object { $_.ProcessName -in $tools[$name] }).Count
            $result["$($name): process name matches="] = [string]$count
        }
    } catch { throw 'Independent process oracle unavailable or invalid' }
    finally { foreach ($item in $processes) { $item.Dispose() } }
    return $result
}
$before = Get-Oracle
$netstatBefore = Get-NetstatOracle
$lines = @(& $CliPath --lang=en remote-inventory)
if ($LASTEXITCODE -ne 0) { throw 'Native remote inventory sample incomplete on hosted runner' }
$netstatAfter = Get-NetstatOracle
$after = Get-Oracle
if ($before.Count -ne 28 -or $after.Count -ne 28 -or $netstatBefore.Count -ne 12 -or $netstatAfter.Count -ne 12) { throw 'Independent inventory sample incomplete' }
$matched = @{ listeners = 0; services = 0; tools = 0 }
$changed = @{ listeners = 0; services = 0; tools = 0 }
$mismatched = @{ listeners = 0; services = 0; tools = 0 }
$netstatMatched = 0
$netstatChanged = 0
$netstatMismatched = 0
$cimDiverged = 0
foreach ($key in $before.Keys) {
    $row = @($lines | Where-Object { $_.StartsWith($key, [StringComparison]::Ordinal) })
    if ($row.Count -ne 1) { throw 'Missing or ambiguous native inventory row' }
    $actual = $row[0].Substring($key.Length)
    $category = if ($key.StartsWith('IPv')) { 'listeners' }
        elseif ($key.StartsWith('Inventory ')) { 'services' }
        else { 'tools' }
    $valid = switch ($category) {
        listeners { $actual -cmatch '^loopback=\d+ wildcard=\d+ other=\d+ unknown_owner=\d+$' }
        services { $actual -cin @($labels.Values) -or $actual -ceq 'service name not found (Win32 1060)' }
        tools { $actual -cmatch '^\d+$' }
    }
    if (-not $valid) { throw 'Malformed native inventory state' }
    if ($category -eq 'listeners') {
        if (-not $netstatBefore.Contains($key) -or -not $netstatAfter.Contains($key)) {
            throw 'Missing netstat aggregate'
        }
        if ($netstatBefore[$key] -cne $netstatAfter[$key]) {
            $netstatChanged++
        } elseif ($actual -cne $netstatAfter[$key]) {
            $netstatMismatched++
            Write-Output "Remote inventory netstat mismatch: $key native=[$actual] netstat=[$($netstatAfter[$key])]"
        } else {
            $netstatMatched++
        }
    }
    if ($before[$key] -cne $after[$key]) {
        $changed[$category]++
        continue
    }
    if ($actual -cne $after[$key]) {
        if ($category -eq 'listeners' -and (Test-DocumentedCimDivergence $key $actual $before[$key] $after[$key] $netstatBefore[$key] $netstatAfter[$key])) {
            $cimDiverged++
            Write-Output "Remote inventory documented CIM divergence (not CIM match): $key native=[$actual] CIM=[$($after[$key])] stable netstat confirms native"
            continue
        }
        $mismatched[$category]++
        # Fixed row key and validated aggregate values only; no raw endpoints or process IDs.
        Write-Output "Remote inventory mismatch: $key native=[$actual] oracle=[$($after[$key])]"
        if ($category -eq 'listeners') {
            $stable = $netstatBefore[$key] -ceq $netstatAfter[$key]
            Write-Output "Remote inventory third source: $key netstat=[$($netstatAfter[$key])] stable=$stable"
        }
        continue
    }
    $matched[$category]++
}
foreach ($category in @('listeners','services','tools')) {
    Write-Output "Remote inventory oracle: $category matched=$($matched[$category]) changed=$($changed[$category]) mismatched=$($mismatched[$category])"
}
$establishedMatched = 0
$establishedChanged = 0
foreach ($family in @('IPv4','IPv6')) {
    $identityKey = "$family TCP non-loopback owner recheck (bounded): "
    $identityRow = @($lines | Where-Object { $_.StartsWith($identityKey, [StringComparison]::Ordinal) })
    if ($identityRow.Count -ne 1 -or $identityRow[0].Substring($identityKey.Length) -cnotmatch '^selected=([0-8]) live=([0-8]) unresolved=([0-8]) capped=([01]) | Where-Object { $_.StartsWith($key, [StringComparison]::Ordinal) })
    if ($row.Count -ne 1) { throw 'Missing or ambiguous established TCP aggregate' }
    $actual = $row[0].Substring($key.Length)
    if (-not ($actual -cmatch '^loopback=(\d+) non_loopback=(\d+) unknown_peer=(\d+) unknown_owner=(\d+)$')) {
        throw 'Malformed established TCP aggregate'
    }
    if ([uint64]$Matches[4] -gt ([uint64]$Matches[1] + [uint64]$Matches[2] + [uint64]$Matches[3])) {
        throw 'Invalid established owner aggregate'
    }
    if ($netstatBefore[$key] -cne $netstatAfter[$key]) {
        $establishedChanged++
    } elseif ($actual -cne $netstatAfter[$key]) {
        throw 'Native established TCP aggregate differs from stable netstat sample'
    } else {
        $establishedMatched++
    }
}
Write-Output "Established TCP netstat oracle: matched=$establishedMatched changed=$establishedChanged; changing counts are inconclusive"
if ($lines -cnotcontains 'Sampled TCP listeners, established endpoints and name/service hints. Publisher unverified. No proof of remote control, network reachability, installation completeness or active remote sessions.') {
    throw 'Missing native inventory limitations'
}
Write-Output "Remote inventory netstat oracle: matched=$netstatMatched changed=$netstatChanged mismatched=$netstatMismatched"
Write-Output "Remote inventory CIM documented divergences=$cimDiverged (not counted as matches)"
if ($netstatMismatched -ne 0 -or $netstatMatched -eq 0) { throw 'Native inventory netstat comparison failed or inconclusive' }
foreach ($category in @('listeners','services','tools')) {
    if ($mismatched[$category] -ne 0) { throw "Native inventory differs from stable $category oracle" }
    if ($matched[$category] -eq 0) { throw "No stable $category comparisons; inconclusive" }
}
Write-Output 'Stable native/netstat comparisons and separately classified CIM divergences only; no publisher identity, active remote session or network reachability established.'
) {
        throw 'Missing or malformed owner recheck aggregate'
    }
    if ([int]$Matches[1] -ne ([int]$Matches[2] + [int]$Matches[3])) {
        throw 'Invalid owner recheck aggregate'
    }
    $key = "$family TCP established (sampled peer scope): "
    $row = @($lines | Where-Object { $_.StartsWith($key, [StringComparison]::Ordinal) })
    if ($row.Count -ne 1) { throw 'Missing or ambiguous established TCP aggregate' }
    $actual = $row[0].Substring($key.Length)
    if (-not ($actual -cmatch '^loopback=(\d+) non_loopback=(\d+) unknown_peer=(\d+) unknown_owner=(\d+)$')) {
        throw 'Malformed established TCP aggregate'
    }
    if ([uint64]$Matches[4] -gt ([uint64]$Matches[1] + [uint64]$Matches[2] + [uint64]$Matches[3])) {
        throw 'Invalid established owner aggregate'
    }
    if ($netstatBefore[$key] -cne $netstatAfter[$key]) {
        $establishedChanged++
    } elseif ($actual -cne $netstatAfter[$key]) {
        throw 'Native established TCP aggregate differs from stable netstat sample'
    } else {
        $establishedMatched++
    }
}
Write-Output "Established TCP netstat oracle: matched=$establishedMatched changed=$establishedChanged; changing counts are inconclusive"
if ($lines -cnotcontains 'Sampled TCP listeners, established endpoints and name/service hints. Publisher unverified. No proof of remote control, network reachability, installation completeness or active remote sessions.') {
    throw 'Missing native inventory limitations'
}
Write-Output "Remote inventory netstat oracle: matched=$netstatMatched changed=$netstatChanged mismatched=$netstatMismatched"
Write-Output "Remote inventory CIM documented divergences=$cimDiverged (not counted as matches)"
if ($netstatMismatched -ne 0 -or $netstatMatched -eq 0) { throw 'Native inventory netstat comparison failed or inconclusive' }
foreach ($category in @('listeners','services','tools')) {
    if ($mismatched[$category] -ne 0) { throw "Native inventory differs from stable $category oracle" }
    if ($matched[$category] -eq 0) { throw "No stable $category comparisons; inconclusive" }
}
Write-Output 'Stable native/netstat comparisons and separately classified CIM divergences only; no publisher identity, active remote session or network reachability established.'
