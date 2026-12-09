# Temporary owned service fixture on an isolated GitHub-hosted Windows runner only.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Service fixture is restricted to GitHub-hosted CI'
}
$name = 'TrivzorM0Fixture'
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Fixture name already exists' }
$target = Join-Path $env:RUNNER_TEMP 'trivzor-scm-fixture'
cargo clippy --locked -p trivzor --all-targets --features ci-service-fixture --target-dir $target -- -D warnings
if ($LASTEXITCODE -ne 0) { throw 'Service fixture Clippy failed' }
cargo test --locked -p trivzor --features ci-service-fixture --target-dir $target service::tests
if ($LASTEXITCODE -ne 0) { throw 'Service status tests failed' }
cargo build --locked -p trivzor --features ci-service-fixture --target-dir $target
if ($LASTEXITCODE -ne 0) { throw 'Service fixture build failed' }
$normal = Start-Process -FilePath (Join-Path $PWD 'target/debug/trivzor.exe') -ArgumentList @('service', '--ci-fixture') -NoNewWindow -Wait -PassThru
if ($normal.ExitCode -ne 1) { throw 'Default portable binary accepts experimental service command' }
$stage = Join-Path $env:ProgramData ("TrivzorM0Fixture-" + [guid]::NewGuid().ToString('N'))
$created = $false
$controller = $null
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    # Restrict only this newly owned fixture directory; never change system policy.
    & icacls.exe $stage /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX'
    if ($LASTEXITCODE -ne 0) { throw 'Fixture directory ACL failed' }
    $exe = Join-Path $stage 'trivzor.exe'
    Copy-Item -LiteralPath (Join-Path $target 'debug/trivzor.exe') -Destination $exe
    $binaryPath = '"' + $exe + '" service --ci-fixture'
    & sc.exe create $name binPath= $binaryPath start= demand obj= 'NT AUTHORITY\LocalService' DisplayName= 'Trivzor M0 CI fixture'
    if ($LASTEXITCODE -ne 0) { throw 'SCM fixture creation failed' }
    $created = $true
    $config = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($config.PathName -ne $binaryPath -or $config.StartMode -ne 'Manual' -or
        $config.StartName -notin @('NT AUTHORITY\LocalService', 'NT AUTHORITY\LOCAL SERVICE')) {
        throw 'Unexpected service fixture path, startup or identity'
    }
    & sc.exe start $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM fixture start failed' }
    $controller = Get-Service -Name $name
    $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
    $running = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($running.ProcessId -eq 0 -or $running.State -ne 'Running') { throw 'Native service not running' }
    Write-Output 'Native SCM service running as LocalService; sensor coverage not established.'
    & sc.exe stop $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM fixture stop failed' }
    $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
    $stopped = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($stopped.ExitCode -eq 0 -and $stopped.ServiceSpecificExitCode -eq 0) {
        Write-Output 'SCM start/stop and read-only Security subscription lifecycle succeeded; positive delivery and coverage unverified.'
    } elseif ($stopped.ExitCode -eq 1066 -and $stopped.ServiceSpecificExitCode -eq 1) {
        Write-Output 'SCM start/stop succeeded; LocalService Security subscription denied (coverage unavailable). No privilege changes.'
    } elseif ($stopped.ExitCode -eq 1066 -and $stopped.ServiceSpecificExitCode -eq 3) {
        Write-Output 'SCM start/stop succeeded; rejected or pending records make sensor interval incomplete.'
    } else {
        throw "Unexpected service outcome: $($stopped.ExitCode)/$($stopped.ServiceSpecificExitCode)"
    }
} finally {
    if ($controller) { $controller.Dispose() }
    if ($created) {
        $current = Get-Service -Name $name -ErrorAction SilentlyContinue
        try {
            if ($current -and $current.Status -ne 'Stopped') {
                & sc.exe stop $name
                $current.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
            }
        } finally {
            if ($current) { $current.Dispose() }
        }
        & sc.exe delete $name
        if ($LASTEXITCODE -ne 0) { throw 'Owned fixture deletion failed' }
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        while ((Get-CimInstance Win32_Service -Filter "Name='$name'") -and [DateTime]::UtcNow -lt $deadline) {
            Start-Sleep -Milliseconds 250
        }
        if (Get-CimInstance Win32_Service -Filter "Name='$name'") { throw 'Owned fixture still registered' }
    }
    Remove-Item -LiteralPath $stage -Recurse -Force
    if (Test-Path -LiteralPath $stage) { throw 'Owned service fixture directory not removed' }
}
Write-Output 'Owned temporary SCM fixture removed.'
