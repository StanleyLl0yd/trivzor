param([Parameter(Mandatory = $true)][string]$CliPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Disposable hosted fixture only'
}
function Get-OracleCounts {
    @(@(Get-SmbSession -ErrorAction Stop).Count, @(Get-SmbSession -IncludeHidden -ErrorAction Stop).Count)
}
function Test-Sample([string]$Phase) {
    $before = @(Get-OracleCounts)
    $lines = @(& $CliPath --lang=en smb-sessions)
    if ($LASTEXITCODE -ne 0) { throw 'Native local server session sample unavailable or partial' }
    $after = @(Get-OracleCounts)
    $rows = @($lines | Where-Object { $_ -match '^SMB server session entries \(sampled state\): [0-9]+$' })
    if ($rows.Count -ne 1 -or $rows[0] -notmatch ': ([0-9]+)$') { throw 'Unexpected native session count' }
    $count = [uint32]$Matches[1]
    if ($before[0] -ne $after[0] -or $before[1] -ne $after[1]) {
        Write-Host "SMB $Phase - INCONCLUSIVE (oracle count changed during sample)"
        return $null
    }
    if ($count -notin $before) { throw 'Stable native count differs from both independent SMB session views' }
    Write-Host "SMB $Phase - native count $count matched independent server-session view"
    return $count
}
$null = Test-Sample 'baseline'
# Use only an already available local administrative share and a newly owned
# empty fixture file on the same runner. Never create/enable a share, change
# policy, supply credentials, read file content or terminate any SMB session.
$root = [IO.Path]::GetPathRoot($env:RUNNER_TEMP)
if ($root -notmatch '^[A-Za-z]:\\$') {
    Write-Host 'SMB loopback fixture INCONCLUSIVE (runner temp is not on a local drive)'
    exit 0
}
$shareName = $root.Substring(0, 1) + '$'
$share = @(Get-SmbShare -Name $shareName -ErrorAction SilentlyContinue)
if ($share.Count -ne 1 -or $share[0].Path -ne $root) {
    Write-Host 'SMB loopback fixture INCONCLUSIVE (existing administrative share unavailable)'
    exit 0
}
$path = Join-Path $env:RUNNER_TEMP ('trivzor-smb-' + [guid]::NewGuid().ToString('N') + '.tmp')
$local = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
$local.Dispose()
try {
    $unc = '\\localhost\' + $shareName + '\' + $path.Substring($root.Length)
    $remote = $null
    try {
        $remote = [IO.File]::Open($unc, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    } catch [IO.IOException], [UnauthorizedAccessException] {
        Write-Host 'SMB loopback fixture INCONCLUSIVE (existing access unavailable)'
    }
    if ($null -ne $remote) {
        try {
            $during = Test-Sample 'controlled loopback open'
            if ($null -ne $during -and $during -gt 0) {
                Write-Host 'SMB local loopback open succeeded; positive native server-session count independently matched (no unique-session attribution)'
            } else {
                Write-Host 'SMB positive server-session evidence INCONCLUSIVE (no stable positive sample)'
            }
        } finally {
            $remote.Dispose()
        }
    }
} finally {
    Remove-Item -LiteralPath $path -ErrorAction Stop
}
Write-Host 'SMB fixture file cleaned up; no share, policy or session configuration changed.'
