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
$normalOwnership = Start-Process -FilePath (Join-Path $PWD 'target/debug/trivzor.exe') -ArgumentList @('service', '--ci-ownership') -NoNewWindow -Wait -PassThru
if ($normalOwnership.ExitCode -ne 1) { throw 'Default portable binary accepts experimental ownership command' }
$normalEtw = Start-Process -FilePath (Join-Path $PWD 'target/debug/trivzor.exe') -ArgumentList @('service', '--ci-etw') -NoNewWindow -Wait -PassThru
if ($normalEtw.ExitCode -ne 1) { throw 'Default portable binary accepts experimental service ETW command' }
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

    # The marker is created by the administrator, not by LocalService.
    # No generic LocalService ACL or ownership of the protected data.
    $serviceSid = ([System.Security.Principal.NTAccount]::new('NT SERVICE', $name)).Translate([System.Security.Principal.SecurityIdentifier])
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    if ($serviceSid.Value -notmatch '^S-1-5-80-(\d+-){4}\d+$') { throw 'Unexpected fixture service SID' }
    $data = Join-Path $stage 'ownership'
    $null = New-Item -ItemType Directory -Path $data
    $marker = Join-Path $data 'marker.txt'
    [IO.File]::WriteAllText($marker, "TRIVZOR-OWNERSHIP-0`n", [Text.Encoding]::ASCII)

    function Protect-FixturePath($path, $serviceRights) {
        $acl = Get-Acl -LiteralPath $path
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
            $acl.RemoveAccessRuleSpecific($rule)
        }
        foreach ($sid in @($systemSid, $adminSid)) {
            $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow))
        }
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($serviceSid, $serviceRights, [System.Security.AccessControl.AccessControlType]::Allow))
        $acl.SetOwner($adminSid)
        Set-Acl -LiteralPath $path -AclObject $acl
        $actual = Get-Acl -LiteralPath $path
        $rules = @($actual.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        if (-not $actual.AreAccessRulesProtected -or $actual.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $adminSid.Value -or $rules.Count -ne 3) { throw 'Unexpected fixture owner or DACL' }
        foreach ($sid in @($systemSid, $adminSid, $serviceSid)) {
            $rule = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid.Value })
            $expected = if ($sid.Value -eq $serviceSid.Value) { $serviceRights -bor [System.Security.AccessControl.FileSystemRights]::Synchronize } else { [System.Security.AccessControl.FileSystemRights]::FullControl }
            if ($rule.Count -ne 1 -or $rule[0].IsInherited -or $rule[0].AccessControlType -ne 'Allow' -or $rule[0].FileSystemRights -ne $expected -or $rule[0].InheritanceFlags -ne 'None' -or $rule[0].PropagationFlags -ne 'None') { throw 'Unexpected fixture DACL entry' }
        }
    }
    Protect-FixturePath $marker ([System.Security.AccessControl.FileSystemRights]::Read -bor [System.Security.AccessControl.FileSystemRights]::Write)
    Protect-FixturePath $data ([System.Security.AccessControl.FileSystemRights]::ReadAndExecute)

    $ownershipPath = '"' + $exe + '" service --ci-ownership'
    & sc.exe config $name binPath= $ownershipPath
    if ($LASTEXITCODE -ne 0) { throw 'Owned fixture command change failed' }
    function Assert-MarkerExclusive($path = $marker) {
        # Independent access attempt while the service owns the file.
        $competing = $null
        $sharingViolation = $false
        try {
            $competing = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        } catch {
            $exception = $_.Exception
            while ($null -ne $exception) {
                if ($exception -is [IO.IOException] -and $exception.HResult -eq -2147024864) {
                    $sharingViolation = $true
                    break
                }
                $exception = $exception.InnerException
            }
        } finally {
            if ($null -ne $competing) { $competing.Dispose() }
        }
        if (-not $sharingViolation) { throw 'Expected independent Win32 sharing violation during service ownership' }
        Write-Output 'Running service excludes competing read/write open (Win32 32).'
    }

    function Invoke-OwnershipFixture($expectedExit, $expectedSpecific, $expectedMarker, [switch]$Preheld) {
        $config = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($config.PathName -ne $ownershipPath -or $config.StartMode -ne 'Manual' -or $config.StartName -ne 'NT AUTHORITY\LocalService') {
            throw 'Unexpected ownership fixture path, startup or identity'
        }
        $held = $null
        try {
            if ($Preheld) {
                $held = [IO.File]::Open($marker, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            }
            & sc.exe start $name
            if ($LASTEXITCODE -ne 0) { throw 'Ownership fixture start failed' }
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
            if ($expectedExit -eq 0) {
                Assert-MarkerExclusive
            }
            & sc.exe stop $name
            if ($LASTEXITCODE -ne 0) { throw 'Ownership fixture stop failed' }
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
        } finally {
            if ($null -ne $held) { $held.Dispose() }
        }
        $stopped = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($stopped.ExitCode -ne $expectedExit -or $stopped.ServiceSpecificExitCode -ne $expectedSpecific -or [IO.File]::ReadAllText($marker, [Text.Encoding]::ASCII) -cne $expectedMarker) {
            throw "Ownership fixture outcome mismatch: $($stopped.ExitCode)/$($stopped.ServiceSpecificExitCode)"
        }
    }

    & sc.exe sidtype $name none
    if ($LASTEXITCODE -ne 0) { throw 'Fixture SID negative-control configuration failed' }
    Invoke-OwnershipFixture 1066 6 "TRIVZOR-OWNERSHIP-0`n"
    Write-Output 'Same LocalService identity without fixture service SID: native access denied, administrator-owned marker unchanged.'
    & sc.exe sidtype $name unrestricted
    if ($LASTEXITCODE -ne 0) { throw 'Fixture service SID configuration failed' }
    Invoke-OwnershipFixture 1066 8 "TRIVZOR-OWNERSHIP-0`n" -Preheld
    Write-Output 'Preheld marker: service reports native sharing violation, marker unchanged.'
    Invoke-OwnershipFixture 0 0 "TRIVZOR-OWNERSHIP-1`n"
    Invoke-OwnershipFixture 0 0 "TRIVZOR-OWNERSHIP-2`n"
    Write-Output 'Orderly SCM restart reopened the marker and advanced the exact persisted state.'
    Invoke-OwnershipFixture 1066 7 "TRIVZOR-OWNERSHIP-2`n"
    Write-Output 'Unexpected terminal marker state rejected without mutation.'

    # Both malformed states must fail closed; only the administrator resets
    # this synthetic precreated marker between independent experiments.
    [IO.File]::WriteAllText($marker, 'TRIVZOR-OWNERSHIP-', [Text.Encoding]::ASCII)
    Invoke-OwnershipFixture 1066 7 'TRIVZOR-OWNERSHIP-'
    [IO.File]::WriteAllText($marker, "TRIVZOR-OWNERSHIP-X`n", [Text.Encoding]::ASCII)
    Invoke-OwnershipFixture 1066 7 "TRIVZOR-OWNERSHIP-X`n"
    Write-Output 'Truncated and same-length invalid marker states rejected unchanged.'

    [IO.File]::WriteAllText($marker, "TRIVZOR-OWNERSHIP-0`n", [Text.Encoding]::ASCII)
    $config = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($config.PathName -cne $ownershipPath -or $config.StartMode -ne 'Manual' -or
        $config.StartName -ne 'NT AUTHORITY\LocalService' -or $config.State -ne 'Stopped' -or
        $config.ProcessId -ne 0 -or $config.ServiceType -ne 'Own Process') {
        throw 'Unexpected configuration before owned crash fixture'
    }
    & sc.exe start $name
    if ($LASTEXITCODE -ne 0) { throw 'Owned crash fixture start failed' }
    $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
    Assert-MarkerExclusive
    $running = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($running.PathName -cne $ownershipPath -or $running.State -ne 'Running' -or
        $running.ProcessId -eq 0 -or $running.ServiceType -ne 'Own Process') {
        throw 'Cannot identify owned crash fixture'
    }
    $ownedProcess = [Diagnostics.Process]::GetProcessById([int]$running.ProcessId)
    try {
        # Pin the process handle before revalidating SCM identity; never
        # terminate by a name search or an unverified PID.
        $handle = $ownedProcess.Handle
        $confirmed = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($handle -eq [IntPtr]::Zero -or $ownedProcess.HasExited -or
            $ownedProcess.MainModule.FileName -ine $exe -or
            $confirmed.ProcessId -ne $ownedProcess.Id -or $confirmed.PathName -cne $ownershipPath -or
            $confirmed.State -ne 'Running' -or $confirmed.ServiceType -ne 'Own Process' -or
            $confirmed.StartName -ne 'NT AUTHORITY\LocalService') {
            throw 'Owned crash fixture identity could not be revalidated'
        }
        $ownedProcess.Kill()
        if (-not $ownedProcess.WaitForExit(5000)) { throw 'Owned crash fixture did not exit' }
    } finally { $ownedProcess.Dispose() }
    $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
    $crashed = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if ($crashed.State -ne 'Stopped' -or $crashed.ProcessId -ne 0 -or $crashed.ExitCode -eq 0 -or
        [IO.File]::ReadAllText($marker, [Text.Encoding]::ASCII) -cne "TRIVZOR-OWNERSHIP-1`n") {
        throw 'Owned crash did not leave the expected previously flushed state and SCM failure'
    }
    Write-Output 'Owned service process terminated without orderly stop; SCM reports failure and flushed marker is readable.'
    Invoke-OwnershipFixture 0 0 "TRIVZOR-OWNERSHIP-2`n"
    Invoke-OwnershipFixture 1066 7 "TRIVZOR-OWNERSHIP-2`n"
    Write-Output 'Restart after owned process termination acquired released handle and advanced exact persisted state.'
    $afterAcl = Get-Acl -LiteralPath $marker
    if ($afterAcl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $adminSid.Value) { throw 'Protected marker ownership changed' }
    Write-Output 'Same LocalService identity with its fixture service SID: bounded marker read/write passed, administrator ownership retained. No Security or ETW rights granted.'

    # Separate protected receipt; existing ownership marker stays unchanged.
    $receipt = Join-Path $data 'etw-receipt.bin'
    [IO.File]::WriteAllBytes($receipt, [byte[]]::new(32))
    Protect-FixturePath $receipt ([System.Security.AccessControl.FileSystemRights]::Read -bor [System.Security.AccessControl.FileSystemRights]::Write)
    $receiptAcl = (Get-Acl -LiteralPath $receipt).Sddl
    $etwPath = '"' + $exe + '" service --ci-etw'
    & sc.exe config $name binPath= $etwPath
    if ($LASTEXITCODE -ne 0) { throw 'Owned ETW fixture command change failed' }
    function Invoke-EtwReceiptFixture([switch]$Preheld, [switch]$ExpectInvalid, [switch]$ExpectDenied) {
        $config = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($config.PathName -cne $etwPath -or $config.StartMode -ne 'Manual' -or
            $config.StartName -ne 'NT AUTHORITY\LocalService' -or $config.State -ne 'Stopped') {
            throw 'Unexpected ETW fixture configuration'
        }
        $before = [Convert]::ToHexString([IO.File]::ReadAllBytes($receipt))
        $held = $null
        try {
            if ($Preheld) {
                $held = [IO.File]::Open($receipt, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            }
            & sc.exe start $name
            if ($LASTEXITCODE -ne 0) { throw 'Owned ETW fixture start failed' }
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(15))
            if (-not ($Preheld -or $ExpectInvalid -or $ExpectDenied)) {
                Assert-MarkerExclusive $receipt
            }
            & sc.exe stop $name
            if ($LASTEXITCODE -ne 0) { throw 'Owned ETW fixture stop failed' }
            $controller.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15))
        } finally {
            if ($null -ne $held) { $held.Dispose() }
        }
        $stopped = Get-CimInstance Win32_Service -Filter "Name='$name'"
        $bytes = [IO.File]::ReadAllBytes($receipt)
        $after = [Convert]::ToHexString($bytes)
        if ($Preheld -or $ExpectInvalid -or $ExpectDenied) {
            $specific = if ($Preheld) { 8 } elseif ($ExpectDenied) { 6 } else { 7 }
            if ($stopped.ExitCode -ne 1066 -or $stopped.ServiceSpecificExitCode -ne $specific -or $before -cne $after) {
                throw 'Preheld or invalid ETW receipt did not fail closed'
            }
            Write-Output 'Protected ETW receipt rejected unchanged before any trace acquisition.'
            return
        }
        if ($stopped.ExitCode -eq 0 -and $stopped.ServiceSpecificExitCode -eq 0) {
            $nonce = (Split-Path $stage -Leaf).Substring('TrivzorM0Fixture-'.Length)
            if ($bytes.Length -ne 32 -or [Text.Encoding]::ASCII.GetString($bytes, 0, 8) -cne 'TRZETW02' -or
                [Convert]::ToHexString($bytes, 8, 16) -ine $nonce -or
                [BitConverter]::ToUInt64($bytes, 24) -in @(0, [uint64]::MaxValue)) {
                throw 'Protected terminal ETW receipt differs from expected generation'
            }
            Write-Output 'LocalService empty ETW: actual StartTrace receipt flushed and read back before stop, generation and handle revalidated, absence verified, terminal receipt flushed. No provider enabled.'
        } elseif ($stopped.ExitCode -eq 1066 -and $stopped.ServiceSpecificExitCode -in @(9,10) -and $before -ceq $after) {
            Write-Output 'LocalService empty ETW: native access denied, protected receipt unchanged; acquisition unverified.'
        } else {
            throw "Unexpected owned ETW outcome: $($stopped.ExitCode)/$($stopped.ServiceSpecificExitCode)"
        }
    }

    & sc.exe sidtype $name none
    if ($LASTEXITCODE -ne 0) { throw 'ETW receipt SID negative-control configuration failed' }
    Invoke-EtwReceiptFixture -ExpectDenied
    & sc.exe sidtype $name unrestricted
    if ($LASTEXITCODE -ne 0) { throw 'ETW receipt service SID configuration failed' }
    Invoke-EtwReceiptFixture -Preheld
    [IO.File]::WriteAllBytes($receipt, [byte[]]::new(31))
    Invoke-EtwReceiptFixture -ExpectInvalid
    [IO.File]::WriteAllBytes($receipt, [byte[]]::new(32))
    Invoke-EtwReceiptFixture
    $terminal = [IO.File]::ReadAllBytes($receipt)
    if ([Text.Encoding]::ASCII.GetString($terminal, 0, 8) -ceq 'TRZETW02') {
        Invoke-EtwReceiptFixture -ExpectInvalid
    }
    if ((Get-Acl -LiteralPath $receipt).Sddl -cne $receiptAcl) { throw 'Protected receipt ACL or owner changed' }
    if ([IO.File]::ReadAllText($marker, [Text.Encoding]::ASCII) -cne "TRIVZOR-OWNERSHIP-2`n") {
        throw 'ETW experiment modified protected marker'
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
