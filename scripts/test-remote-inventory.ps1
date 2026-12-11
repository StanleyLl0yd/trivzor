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
$lines = @(& $CliPath --lang=en remote-inventory)
if ($LASTEXITCODE -ne 0) { throw 'Native remote inventory sample incomplete on hosted runner' }
$after = Get-Oracle
if ($before.Count -ne 28 -or $after.Count -ne 28) { throw 'Independent inventory sample incomplete' }
$matched = @{ listeners = 0; services = 0; tools = 0 }
$changed = @{ listeners = 0; services = 0; tools = 0 }
$mismatched = @{ listeners = 0; services = 0; tools = 0 }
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
    if ($before[$key] -cne $after[$key]) {
        $changed[$category]++
        continue
    }
    if ($actual -cne $after[$key]) {
        $mismatched[$category]++
        # Fixed row key and validated aggregate values only; no raw endpoints or process IDs.
        Write-Output "Remote inventory mismatch: $key native=[$actual] oracle=[$($after[$key])]"
        continue
    }
    $matched[$category]++
}
foreach ($category in @('listeners','services','tools')) {
    Write-Output "Remote inventory oracle: $category matched=$($matched[$category]) changed=$($changed[$category]) mismatched=$($mismatched[$category])"
}
if ($lines -cnotcontains 'Sampled listeners and name/service matches only. Publisher unverified. No proof of network reachability, installation completeness or active remote sessions.') {
    throw 'Missing native inventory limitations'
}
foreach ($category in @('listeners','services','tools')) {
    if ($mismatched[$category] -ne 0) { throw "Native inventory differs from stable $category oracle" }
    if ($matched[$category] -eq 0) { throw "No stable $category comparisons; inconclusive" }
}
Write-Output 'Independent stable aggregate comparisons only; no publisher identity, active remote session or network reachability established.'
