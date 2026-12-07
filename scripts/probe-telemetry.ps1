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
