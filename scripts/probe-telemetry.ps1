# Read-only candidate provider inventory. No event payload, tracing session, configuration change or capture.
$ErrorActionPreference = 'Stop'
$providers = @(
    'Microsoft-Windows-Security-Auditing',
    'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS',
    'Microsoft-Windows-TerminalServices-LocalSessionManager',
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager',
    'Microsoft-Windows-WinRM',
    'Microsoft-Windows-WMI-Activity',
    'Microsoft-Windows-RPC',
    'Microsoft-Windows-Eventlog',
    'Microsoft-Windows-Kernel-Registry',
    'Microsoft-Windows-DxgKrnl',
    'Microsoft-Windows-Win32k'
)
foreach ($name in $providers) {
    try {
        $null = Get-WinEvent -ListProvider $name -ErrorAction Stop
        Write-Output "$name : metadata accessible; detection unverified"
    } catch {
        Write-Output "$name : metadata unavailable or inaccessible; detection unknown"
    }
}
Write-Output 'Provider visibility is not sensor coverage; no actual actions exercised.'

# Static event schemas only: no event instances, trace sessions or user payload.
$groups = [ordered]@{
    'Microsoft-Windows-DXGI' = 'DuplicateOutput|Duplication|Capture'
    'Microsoft-Windows-Dwm-Core' = 'Capture|Duplication'
    'Microsoft-Windows-DxgKrnl' = 'Capture|Duplication'
    'Microsoft-Windows-Win32k' = 'SetWindowsHook|KeyboardHook|LowLevelHook|RegisterRawInput|Hook'
    'Microsoft-Windows-RPC' = 'InterfaceUuid|InterfaceId|ProcNum|ProtocolSequence'
}
# Only sanitized static names, never templates or event payloads, enter logs.
function Format-SchemaToken([string] $value) {
    if ([string]::IsNullOrEmpty($value)) { return '-' }
    if ($value -cmatch '^[A-Za-z0-9_.:-]{1,96}
    try {
        $metadata = Get-WinEvent -ListProvider $name -ErrorAction Stop
        $events = @($metadata.Events)
        $matches = @($events | Where-Object {
            $schema = "$($_.Task.Name) $($_.Opcode.Name) $($_.Template)"
            $schema -match $groups[$name]
        })
        $ids = @($matches | Select-Object -First 24 | ForEach-Object { "$($_.Id)v$($_.Version)" })
        Write-Output "$name : static schema count=$($events.Count); keyword candidates=$($matches.Count); first IDs=$($ids -join ',')"
        foreach ($candidate in ($matches | Select-Object -First 24)) {
            $task = Format-SchemaToken $candidate.Task.Name
            $opcode = Format-SchemaToken $candidate.Opcode.Name
            $fields = @()
            $fieldCount = 0
            $fieldState = 'available'
            try {
                if ($candidate.Template) {
                    # Local provider manifest metadata, not an event instance.
                    $template = [xml] $candidate.Template
                    $nodes = @($template.SelectNodes("//*[local-name()='data']"))
                    $fieldCount = $nodes.Count
                    $fields = @($nodes | Select-Object -First 32 | ForEach-Object {
                        "$(Format-SchemaToken ($_.GetAttribute('name'))):$(Format-SchemaToken ($_.GetAttribute('inType')))"
                    })
                }
            } catch {
                $fieldState = 'unavailable'
            }
            Write-Output "$name : schema $($candidate.Id)v$($candidate.Version); task=$task; opcode=$opcode; fields=$fieldCount ($fieldState); first names/types=$($fields -join ',')"
        }
    } catch {
        Write-Output "$name : schema unavailable or inaccessible; detection unknown"
    }
}
Write-Output 'Static schema candidates are not proof of action, method, attribution or runtime coverage.'
) { return $value }
    return '<unavailable>'
}
Write-Output "Schema host OS version: $([Environment]::OSVersion.Version)"
foreach ($name in $groups.Keys) {
    try {
        $metadata = Get-WinEvent -ListProvider $name -ErrorAction Stop
        $events = @($metadata.Events)
        $matches = @($events | Where-Object {
            $schema = "$($_.Task.Name) $($_.Opcode.Name) $($_.Template)"
            $schema -match $groups[$name]
        })
        $ids = @($matches | Select-Object -First 24 | ForEach-Object { "$($_.Id)v$($_.Version)" })
        Write-Output "$name : static schema count=$($events.Count); keyword candidates=$($matches.Count); first IDs=$($ids -join ',')"
    } catch {
        Write-Output "$name : schema unavailable or inaccessible; detection unknown"
    }
}
Write-Output 'Static schema candidates are not proof of action, method, attribution or runtime coverage.'
