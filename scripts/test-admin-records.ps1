param([Parameter(Mandatory)][string]$CliPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:TRIVZOR_CI_ADMIN_SAMPLE -ne '1') { throw 'Hosted fixture only' }
$kinds = @(
    @{ Provider = 'Microsoft-Windows-WinRM'; Guid = 'a7975c8f-ac13-49f1-87da-5a984a4ab417'; Id = 6; Label = 'WinRM client session creation record' },
    @{ Provider = 'Microsoft-Windows-WinRM'; Guid = 'a7975c8f-ac13-49f1-87da-5a984a4ab417'; Id = 91; Label = 'WinRM server shell creation record' },
    @{ Provider = 'Microsoft-Windows-WMI-Activity'; Guid = '1418ef04-b0b4-4623-bf7e-d74ab47bbdaa'; Id = 5858; Label = 'WMI operation error record' }
)
function Get-HeaderRecords($kind) {
    $channel = $kind.Provider + '/Operational'
    $xpath = "*[System[Provider[@Name='$($kind.Provider)'] and EventID=$($kind.Id) and Version=0]]"
    try {
        $records = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents 8 -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw 'Operational header query unavailable' }
        $records = @()
    }
    foreach ($record in $records) {
        if ($record.Id -ne $kind.Id -or $record.ProviderName -ne $kind.Provider -or $record.ProviderId -ne [guid]$kind.Guid -or $record.LogName -ne $channel -or $null -eq $record.Version -or $record.Version -ne 0) {
            throw 'Unexpected operational record identity'
        }
        try {
            # No rendering, payload access, identity output or persistent storage.
            [pscustomobject]@{ RecordId = $record.RecordId; TimeCreated = $record.TimeCreated }
        } finally { $record.Dispose() }
    }
}
foreach ($kind in $kinds) {
    $provider = Get-WinEvent -ListProvider $kind.Provider
    try {
        if ($provider.Id -ne [guid]$kind.Guid) { throw 'Operational provider mismatch' }
        $schema = @($provider.Events | Where-Object { $_.Id -eq $kind.Id -and $_.Version -eq 0 })
        if ($schema.Count -ne 1) { throw 'Operational v0 schema unavailable' }
    } finally { $provider.Dispose() }
    $before = @(Get-HeaderRecords $kind).Count
    $lines = @(& $CliPath --lang=en admin-history)
    if ($LASTEXITCODE -ne 0) { throw 'WinRM / WMI sample unavailable' }
    $after = @(Get-HeaderRecords $kind).Count
    $line = @($lines | Where-Object { $_ -match ('^' + [regex]::Escape($kind.Label) + ' \(' + $kind.Id + '\): (?:[0-7]|8\+)$') })
    if ($line.Count -ne 1) { throw 'Operational count missing or malformed' }
    if ($before -ne $after) {
        Write-Output "Operational record $($kind.Id): INCONCLUSIVE (changing bounded count)"
        continue
    }
    $count = if ($after -eq 8) { '8+' } else { [string]$after }
    if ($line[0] -ne "$($kind.Label) ($($kind.Id)): $count") { throw 'Operational sample differs from stable oracle' }
    Write-Output "Operational record $($kind.Id): bounded count matched independent header query ($count)"
}
# A local read-only query against a random nonexistent class; no credentials,
# listener, remote shell, service or audit configuration change.
$dir = Join-Path ([IO.Path]::GetTempPath()) ('trivzor-admin-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $dir
$proc = $null
try {
    $out = Join-Path $dir 'stdout.txt'
    $err = Join-Path $dir 'stderr.txt'
    $proc = Start-Process -FilePath $CliPath -ArgumentList @('--lang=en','admin-watch','12') -RedirectStandardOutput $out -RedirectStandardError $err -PassThru
    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    while ([DateTime]::UtcNow -lt $deadline -and -not $proc.HasExited) {
        if (Test-Path -LiteralPath $out) {
            if (@(Get-Content -LiteralPath $out -ErrorAction SilentlyContinue) -contains 'WinRM / WMI subscriptions open; coverage unknown.') {
                $ready = $true
                break
            }
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $ready) { throw 'Future-only subscriptions did not report readiness' }
    $before = @(Get-HeaderRecords $kinds[2])
    $start = [DateTime]::UtcNow
    $invalidClass = $false
    try {
        $null = Get-CimInstance -Namespace root/cimv2 -ClassName ('TrivzorM0Missing_' + [guid]::NewGuid().ToString('N')) -OperationTimeoutSec 3 -ErrorAction Stop
    } catch [Microsoft.Management.Infrastructure.CimException] {
        $invalidClass = [int]$_.Exception.StatusCode -eq 5
    } catch {
        # No raw exception or query data emitted.
    }
    if (-not $proc.WaitForExit(16000)) { throw 'Future-only fixture timed out' }
    $end = [DateTime]::UtcNow
    if ($proc.ExitCode -ne 0) { throw 'Future-only fixture incomplete' }
    $lines = @(Get-Content -LiteralPath $out)
    $lines | Write-Output
    if (@($lines | Where-Object { $_ -match '^.+ \((6|91|5858)\): \d+ \| subscription open$' }).Count -ne 3) { throw 'Future-only status missing' }
    $after = @(Get-HeaderRecords $kinds[2])
    $new = @($after | Where-Object {
        $null -ne $_.TimeCreated -and $null -ne $_.RecordId -and
        $_.TimeCreated.ToUniversalTime() -ge $start -and
        $_.TimeCreated.ToUniversalTime() -le $end -and
        $_.RecordId -notin $before.RecordId
    })
    $live = @($lines | Where-Object { $_ -match '^WMI operation error record \(5858\): \d+ \| subscription open$' })
    if ($live.Count -ne 1) { throw 'WMI future count unavailable' }
    $match = [regex]::Match($live[0], ': (\d+) \|')
    $count = [uint64]$match.Groups[1].Value
    if (-not $invalidClass -or $new.Count -eq 0) {
        Write-Output 'Controlled WMI failure: INCONCLUSIVE (invalid-class or new matching header unavailable)'
    } elseif ($count -eq 0) {
        # The process-exit bound includes the final snapshot/exit race.
        Write-Output 'Controlled WMI failure: INCONCLUSIVE (new header not observed during live interval)'
    } else {
        Write-Output 'Controlled WMI invalid-class failure, new independent 5858 header and positive future-only count observed; interval association only, no unique linkage or remote origin.'
    }
} finally {
    if ($null -ne $proc) {
        if (-not $proc.HasExited) { $proc.Kill(); $proc.WaitForExit() }
        $proc.Dispose()
    }
    Remove-Item -LiteralPath $dir -Recurse -Force
}
