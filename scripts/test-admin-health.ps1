param([Parameter(Mandatory)][string]$CliPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Hosted read-only fixture only' }
$services = @('TermService','LanmanServer','RemoteRegistry','WinRM','Winmgmt')
$channels = @(
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational',
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
    'Microsoft-Windows-WinRM/Operational',
    'Microsoft-Windows-WMI-Activity/Operational'
)
$labels = @{
    Running = 'running'; Stopped = 'stopped'; StartPending = 'start pending'
    StopPending = 'stop pending'; Paused = 'paused'; PausePending = 'pause pending'
    ContinuePending = 'continue pending'
}
function Get-Oracle {
    $result = [ordered]@{}
    foreach ($name in $services) {
        try {
            $service = @(Get-Service -Name $name -ErrorAction Stop)
            if ($service.Count -ne 1 -or $service[0].Name -ne $name) { throw 'Unexpected service identity' }
            try {
                $state = $service[0].Status.ToString()
                if (-not $labels.ContainsKey($state)) { throw 'Unknown service state' }
                $result["$name service (sample): "] = $labels[$state]
            } finally { $service[0].Dispose() }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName,*') { throw }
            $result["$name service (sample): "] = 'not installed (Win32 1060)'
        }
    }
    foreach ($name in $channels) {
        try {
            $channel = @(Get-WinEvent -ListLog $name -ErrorAction Stop)
            if ($channel.Count -ne 1 -or $channel[0].LogName -ne $name) { throw 'Unexpected channel identity' }
            try {
                if ($channel[0].IsEnabled -isnot [bool]) { throw 'Unexpected channel state' }
                $result["$name channel (sample): "] = if ($channel[0].IsEnabled) { 'enabled' } else { 'disabled' }
            } finally { $channel[0].Dispose() }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingLogsFound,*') { throw }
            $result["$name channel (sample): "] = 'not found (Win32 15007)'
        }
    }
    return $result
}
$before = Get-Oracle
$lines = @(& $CliPath --lang=en admin-health)
if ($LASTEXITCODE -ne 0) { throw 'Native administration prerequisite sample incomplete' }
$after = Get-Oracle
if ($before.Count -ne 9 -or $after.Count -ne 9) { throw 'Independent sample incomplete' }
$lines | Write-Output
if ($lines -notcontains 'Service and channel states do not establish network exposure, remote access, command execution or event delivery. No settings changed.') {
    throw 'Missing coverage limitation'
}
foreach ($key in $before.Keys) {
    $row = @($lines | Where-Object { $_.StartsWith($key, [StringComparison]::Ordinal) })
    if ($row.Count -ne 1) { throw "Missing or ambiguous native state: $key" }
    $actual = $row[0].Substring($key.Length)
    if ($before[$key] -ne $after[$key]) {
        if ($actual -notin @($labels.Values) -and $actual -notin @('enabled','disabled','not installed (Win32 1060)','not found (Win32 15007)')) {
            throw "Malformed native state: $key"
        }
        Write-Output "$key INCONCLUSIVE (state changed during comparison)"
        continue
    }
    if ($actual -ne $after[$key]) { throw "Native state differs from stable oracle: $key" }
    Write-Output "$key independent stable state matched"
}
