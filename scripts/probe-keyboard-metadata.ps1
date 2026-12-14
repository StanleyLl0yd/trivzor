# Static Win32k API audit schema discovery only. No live event or input access.
param([switch]$RequireRegistrationSchema)
$ErrorActionPreference = 'Stop'
$providerName = 'Microsoft-Windows-Win32k'
$expectedGuid = [guid]'8c416c79-d49b-4f01-a467-e56d3aa8234c'
$targets = [ordered]@{
    '1000' = 'WinEvent registration control (not keyboard evidence)'
    '1001' = 'Raw input registration candidate'
    '1002' = 'Keyboard hook registration candidate'
    '1003' = 'Key-state query behavior candidate'
}
function Safe-Token([string]$Value) {
    if ([string]::IsNullOrEmpty($Value)) { return '-' }
    if ($Value -cmatch '^[A-Za-z0-9_.:-]{1,96}$') { return $Value }
    return '<unavailable>'
}
function Schema-Fields([string]$Template) {
    if ([string]::IsNullOrEmpty($Template)) { return }
    if ($Template.Length -gt 65536) { throw 'Static template size outside limit' }
    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 65536
    $inputReader = [IO.StringReader]::new($Template)
    $reader = [System.Xml.XmlReader]::Create($inputReader, $settings)
    try {
        $count = 0
        while ($reader.Read()) {
            if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element -or $reader.LocalName -cne 'data') { continue }
            $count++
            if ($count -gt 64) { throw 'Static field count outside limit' }
            $name = Safe-Token ($reader.GetAttribute('name'))
            $type = Safe-Token ($reader.GetAttribute('inType'))
            if ($name -eq '<unavailable>' -or $type -eq '<unavailable>' -or $name -eq '-' -or $type -eq '-') {
                throw 'Unknown static field name or type'
            }
            '{0}:{1}' -f $name, $type
        }
    } finally {
        $reader.Dispose()
        $inputReader.Dispose()
    }
}
$sample = @(Schema-Fields '<template xmlns="http://schemas.microsoft.com/win/2004/08/events"><data name="Example" inType="win:UInt32"/></template>')
if ($sample.Count -ne 1 -or $sample[0] -cne 'Example:win:UInt32') {
    throw 'Static schema parser control failed'
}
$rejected = $false
try {
    $null = @(Schema-Fields '<!DOCTYPE template [<!ENTITY x "test">]><template><data name="&x;" inType="win:UInt32"/></template>')
} catch { $rejected = $true }
if (-not $rejected) { throw 'DTD negative control failed' }
Write-Output 'Static schema parser controls passed.'
$os = [Environment]::OSVersion.Version
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture
Write-Output "Win32k metadata host: OS=$os architecture=$arch"
try {
    $provider = Get-WinEvent -ListProvider $providerName -ErrorAction Stop
} catch {
    if ($RequireRegistrationSchema) { throw 'Required Win32k registration schema unavailable' }
    Write-Output 'Provider metadata unavailable; all candidates unknown. No runtime coverage.'
    return
}
try {
    if ($provider.Id -ne $expectedGuid -or $provider.Name -cne $providerName) {
        throw 'Unexpected Win32k provider identity'
    }
    $events = @($provider.Events)
    if ($events.Count -gt 4096) { throw 'Provider descriptor count outside limit' }
    Write-Output "Exact Win32k provider identity verified; static descriptors=$($events.Count)"
    $keyword = @($provider.Keywords | Where-Object { $_.Name -ceq 'AuditApiCalls' })
    if ($keyword.Count -eq 1) {
        $mask = [BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$keyword[0].Value), 0)
        Write-Output ('Static AuditApiCalls keyword: 0x{0:x16}' -f $mask)
    } else {
        Write-Output 'Static AuditApiCalls keyword absent or ambiguous; unknown.'
    }
    $required = @{
        '1000' = 'e9b2f9b88b2261561f1c8944a44ae1c098498f81d9841bea590efb409d190b47'
        '1001' = '3e858f713e6f5c8420f61f25b8f3d29cb7eea2bf333c077e3ecb3e9147ade8f4'
    }
    $verified = @{}
    foreach ($id in $targets.Keys) {
        $matches = @($events | Where-Object { $_.Id -eq [int]$id })
        $label = $targets[$id]
        if ($matches.Count -eq 0) {
            Write-Output "Candidate $id ($label): no static descriptor; runtime unknown."
            continue
        }
        if ($matches.Count -gt 16) { throw 'Candidate version count outside limit' }
        $versions = @($matches | Group-Object Version | Where-Object Count -ne 1)
        if ($versions.Count -ne 0) {
            Write-Output "Candidate $id ($label): ambiguous static versions; runtime unknown."
            continue
        }
        foreach ($event in ($matches | Sort-Object Version)) {
            $task = Safe-Token ($event.Task.Name)
            $opcode = Safe-Token ($event.Opcode.Name)
            $level = Safe-Token ($event.Level.Name)
            $eventMask = [uint64]0
            foreach ($item in $event.Keywords) {
                $eventMask = $eventMask -bor [BitConverter]::ToUInt64([BitConverter]::GetBytes([int64]$item.Value), 0)
            }
            $version = [int]$event.Version
            $fieldState = 'available'
            $fields = @()
            try { $fields = @(Schema-Fields $event.Template) }
            catch { $fieldState = 'unavailable' }
            $canonical = "$id|$version|$task|$opcode|$level|$($eventMask.ToString('x16'))|$($fields -join '|')"
            $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))).ToLowerInvariant()
            Write-Output "Candidate $id v$version ($label): task=$task opcode=$opcode level=$level keyword=0x$($eventMask.ToString('x16')) fields=$($fields.Count) ($fieldState) schema_sha256=$fingerprint"
            Write-Output "Static field names/types: $($fields -join ',')"
            if ($required.ContainsKey($id) -and $matches.Count -eq 1 -and $fieldState -ceq 'available' -and $fingerprint -ceq $required[$id]) { $verified[$id] = $true }
        }
    }
    if ($RequireRegistrationSchema -and ($verified.Count -ne 2 -or $keyword.Count -ne 1 -or $mask -ne [uint64]0x400)) {
        throw 'Exact Win32k registration schema preflight failed; no trace authorized'
    }
    if ($RequireRegistrationSchema) { Write-Output 'Exact registration schema preflight passed.' }
} finally {
    $provider.Dispose()
}
Write-Output 'Static metadata only; registration, delivery, attribution, actual keylogging and supported coverage remain unverified.'
