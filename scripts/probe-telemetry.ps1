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
