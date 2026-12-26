# Shared local numeric netstat oracle. No connection or name resolution.
function Get-NetstatOracle {
    param([ValidateSet('IPv4','IPv6')][string]$OnlyFamily, [switch]$StrictState)
    $ports = [ordered]@{ '22' = 'SSH'; '445' = 'SMB'; '3389' = 'RDP'; '5985' = 'WinRM HTTP'; '5986' = 'WinRM HTTPS' }
    $result = [ordered]@{}
    $counts = @{}
    $exe = Join-Path ([Environment]::SystemDirectory) 'netstat.exe'
    foreach ($case in @(@{ Family = 'IPv4'; Protocol = 'tcp' }, @{ Family = 'IPv6'; Protocol = 'tcpv6' })) {
        if ($OnlyFamily -and $OnlyFamily -cne $case.Family) { continue }
        $family = $case.Family
        $seenTcp = 0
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
            $seenTcp++
            # Localized or unexpected state labels cannot be interpreted as
            # zero listeners/established connections on a client.
            if ($StrictState -and $state -cnotin @('LISTENING','ESTABLISHED','CLOSED','SYN_SENT',
                'SYN_RECEIVED','FIN_WAIT_1','FIN_WAIT_2','CLOSE_WAIT','CLOSING','LAST_ACK','TIME_WAIT','DELETE_TCB','BOUND')) {
                throw 'Unrecognized netstat TCP state; independent sample inconclusive'
            }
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
        if ($StrictState -and $seenTcp -eq 0) { throw 'No TCP rows; independent sample inconclusive' }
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
