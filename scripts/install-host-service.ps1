#requires -Version 5.1
<#
.SYNOPSIS
    Installs, initializes, or upgrades the standalone AntiGravity Remote Host Daemon on a Windows host.

.DESCRIPTION
    Copies dist/antigravity-remote-host.mjs into $DataDir\bin\antigravity-remote-host.mjs, runs
    `init` to generate persistent Ed25519 identity keys and host-policy.json (defaulting to
    maxAllowedMode="bridged", allowTurbo=false, or Full Unrestricted Turbo when -UnrestrictedTurbo
    is supplied), optionally writes daemon-config.json for HTTPS mTLS (-HttpsPort), hardens NTFS
    owner-only ACLs via icacls, installs the user-scoped `antigravity-remote` CLI PATH shim
    (unless -SkipPathShim is specified), and optionally registers the current-user Windows
    Scheduled Task ("AntiGravityRemoteHost") to keep the Host Daemon running in the background.

    When -UpgradeOnly is specified, performs a non-destructive binary-only upgrade: stops the
    running Scheduled Task if active, backs up antigravity-remote-host.mjs to
    antigravity-remote-host.prev.mjs, replaces only the .mjs bundle with owner-only ACLs, skips
    `init` and skips rewriting host-policy.json and daemon-config.json, restarts the Scheduled
    Task, probes local health, and updates the CLI bundle and User PATH shims (unless -SkipPathShim
    is specified).

.PARAMETER SourceBundle
    Path to dist/antigravity-remote-host.mjs.

.PARAMETER CliBundle
    Optional path to dist/antigravity-remote-cli.mjs. Defaults to <repo>\dist\antigravity-remote-cli.mjs.
    When present (and -SkipPathShim is not specified), installs the CLI bundle and User PATH shims
    under $DataDir\bin\.

.PARAMETER SkipPathShim
    Skip installing the CLI bundle copy, antigravity-remote.{cmd,ps1} shims, and User PATH entry.

.PARAMETER DataDir
    Target remote host data directory. Defaults to $HOME\.gemini\config\antigravity-remote.

.PARAMETER DisplayName
    Human-readable host display name advertised in HostCard. Defaults to $env:COMPUTERNAME.

.PARAMETER UnrestrictedTurbo
    Initialize host-policy.json with Full Unrestricted Turbo mode (unrestrictedTurbo=true,
    allowArbitraryCwd=true, defaultMode="turbo", unlimited 0 caps). Ignored when -UpgradeOnly is set.

.PARAMETER HttpsPort
    Optional HTTPS mTLS listen port (e.g. 8443). When > 0, configures daemon-config.json to bind
    0.0.0.0:<HttpsPort> using certificates in $DataDir\certs\{host.crt,host.key,ca.crt}.
    Ignored when -UpgradeOnly is set.

.PARAMETER EnableGrpc
    Optional switch enabling the dedicated A2A v1.0 gRPC listener (pure lf.a2a.v1.A2AService)
    on port -GrpcPort (default 8444 when -GrpcPort is 0) and creating the inbound Windows Firewall
    rule "AntiGravity-Remote-gRPC-In-TCP" when elevated. Ignored when -UpgradeOnly is set.

.PARAMETER GrpcPort
    Optional A2A v1.0 gRPC listen port (default 8444 when -EnableGrpc is set). Specifying a port
    > 0 automatically enables gRPC (grpcEnabled=true) in daemon-config.json and attempts to create
    the inbound Windows Firewall rule "AntiGravity-Remote-gRPC-In-TCP". Ignored when -UpgradeOnly is set.

.PARAMETER RegisterTask
    Optionally register a current-user Windows Scheduled Task ("AntiGravityRemoteHost")
    that runs `node <DataDir>\bin\antigravity-remote-host.mjs serve --data-dir <DataDir>` at logon.

.PARAMETER UpgradeOnly
    Non-destructive binary-only upgrade: stops AntiGravityRemoteHost, backs up the existing
    antigravity-remote-host.mjs to antigravity-remote-host.prev.mjs, replaces only the .mjs
    bundle with owner-only ACLs, skips init and preserves host-policy.json, daemon-config.json,
    and certs/ untouched, then restarts the service and verifies health.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [string]$SourceBundle = '',

    [Parameter()]
    [string]$CliBundle = '',

    [Parameter()]
    [switch]$SkipPathShim,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$DataDir = (Join-Path $HOME '.gemini\config\antigravity-remote'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$DisplayName = $env:COMPUTERNAME,

    [Parameter()]
    [switch]$UnrestrictedTurbo,

    [Parameter()]
    [ValidateRange(0, 65535)]
    [int]$HttpsPort = 0,

    [Parameter()]
    [switch]$EnableGrpc,

    [Parameter()]
    [ValidateRange(0, 65535)]
    [int]$GrpcPort = 0,

    [Parameter()]
    [switch]$RegisterTask,

    [Parameter()]
    [switch]$UpgradeOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $PSScriptRoot
} else {
    Split-Path -Parent $MyInvocation.MyCommand.Path
}
$repoRoot = Split-Path -Parent $scriptDir

if ([string]::IsNullOrWhiteSpace($SourceBundle)) {
    $SourceBundle = Join-Path $repoRoot 'dist\antigravity-remote-host.mjs'
}
if (-not $PSBoundParameters.ContainsKey('CliBundle') -and [string]::IsNullOrWhiteSpace($CliBundle)) {
    $CliBundle = Join-Path $repoRoot 'dist\antigravity-remote-cli.mjs'
}

$resolvedBundle = [System.IO.Path]::GetFullPath($SourceBundle)
$resolvedDataDir = [System.IO.Path]::GetFullPath($DataDir)
$resolvedCliBundle = ''
if (-not [string]::IsNullOrWhiteSpace($CliBundle)) {
    $resolvedCliBundle = [System.IO.Path]::GetFullPath($CliBundle)
}

function Assert-SafeInstallerPath {
    param(
        [Parameter(Mandatory)][string]$Value,
        [Parameter(Mandatory)][string]$Label,
        [switch]$AllowSpace
    )
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Unsafe empty path rejected for $Label."
    }
    if ($Value -match '[\x00-\x1f\x7f"&|;<>^`%!$]' -or $Value -match '[\u2018-\u201F\u2013-\u2015]') {
        throw "Unsafe control/shell character rejected in ${Label}: '$Value'."
    }
    if ((-not $AllowSpace) -and ($Value -match '\s')) {
        throw "Unexpected whitespace rejected in ${Label}: '$Value'."
    }
    if (Test-Path -LiteralPath $Value) {
        $item = Get-Item -LiteralPath $Value -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security refusal: $Label ('$Value') is a symlink or junction (ReparsePoint)."
        }
    }
}

if ($DisplayName -match '[\x00-\x1f\x7f"&|;<>^`%!$\s]') {
    throw "Unsafe characters or whitespace rejected in DisplayName: '$DisplayName'."
}
Assert-SafeInstallerPath -Value $resolvedBundle -Label 'SourceBundle' -AllowSpace
Assert-SafeInstallerPath -Value $resolvedDataDir -Label 'DataDir' -AllowSpace
if (-not [string]::IsNullOrWhiteSpace($resolvedCliBundle)) {
    Assert-SafeInstallerPath -Value $resolvedCliBundle -Label 'CliBundle' -AllowSpace
}

if (-not (Test-Path -LiteralPath $resolvedBundle -PathType Leaf)) {
    throw "Host daemon bundle not found at '$resolvedBundle'. Run 'npm run build' first."
}

$nodeCmd = Get-Command 'node' -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
    throw "Node.js ('node') was not found on PATH."
}

& $nodeCmd.Source '--check' $resolvedBundle
if ($LASTEXITCODE -ne 0) {
    throw "Source Host Daemon bundle '$resolvedBundle' failed syntax verification (exit code $LASTEXITCODE)."
}

$taskName = 'AntiGravityRemoteHost'
$binDir = Join-Path $resolvedDataDir 'bin'
$destScript = Join-Path $binDir 'antigravity-remote-host.mjs'
$backupScript = Join-Path $binDir 'antigravity-remote-host.prev.mjs'
$principal = if ($env:USERDOMAIN) { "$($env:USERDOMAIN)\$($env:USERNAME)" } else { $env:USERNAME }

function Test-LocalTcpPort {
    param(
        [Parameter(Mandatory = $true)]
        [int]$Port,
        [Parameter()]
        [int]$TimeoutMs = 1500
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne($TimeoutMs, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Install-CliPathShim {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetBinDir,

        [Parameter()]
        [string]$CliSourcePath = '',

        [Parameter(Mandatory = $true)]
        [string]$NodeExecutable,

        [Parameter(Mandatory = $true)]
        [string]$OwnerPrincipal
    )

    $destCliScript = Join-Path $TargetBinDir 'antigravity-remote-cli.mjs'
    $backupCliScript = Join-Path $TargetBinDir 'antigravity-remote-cli.prev.mjs'
    $cmdShimPath = Join-Path $TargetBinDir 'antigravity-remote.cmd'
    $ps1ShimPath = Join-Path $TargetBinDir 'antigravity-remote.ps1'

    $hasCliSource = (-not [string]::IsNullOrWhiteSpace($CliSourcePath)) -and (Test-Path -LiteralPath $CliSourcePath -PathType Leaf)
    $hasExistingCli = Test-Path -LiteralPath $destCliScript -PathType Leaf
    if (-not $hasCliSource -and -not $hasExistingCli) {
        Write-Host "[cli] Note: CLI source bundle not found at '$CliSourcePath' and no existing '$destCliScript'; skipping CLI PATH shim installation (run 'npm run build' to produce it)." -ForegroundColor Yellow
        return
    }

    if ($TargetBinDir.IndexOf(';') -ge 0 -or $TargetBinDir -match '[\x00-\x1f\x7f"&|<>^`%!$]') {
        throw "Cannot install CLI PATH shim for '$TargetBinDir' because -DataDir contains unsafe characters or ';'. Use a clean -DataDir path or pass -SkipPathShim."
    }
    if (Test-Path -LiteralPath $TargetBinDir) {
        $binItem = Get-Item -LiteralPath $TargetBinDir -Force
        if (($binItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Security refusal: bin directory '$TargetBinDir' is a ReparsePoint."
        }
    }

    if ($hasCliSource) {
        & $NodeExecutable '--check' $CliSourcePath
        if ($LASTEXITCODE -ne 0) {
            throw "Source CLI bundle '$CliSourcePath' failed syntax verification (exit code $LASTEXITCODE)."
        }
    }

    if (-not (Test-Path -LiteralPath $TargetBinDir -PathType Container)) {
        if ($PSCmdlet.ShouldProcess($TargetBinDir, 'Create host bin directory with owner-only ACL')) {
            New-Item -ItemType Directory -Path $TargetBinDir -Force | Out-Null
            & icacls $TargetBinDir /inheritance:r /grant:r "${OwnerPrincipal}:(OI)(CI)(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to harden owner-only ACL on '$TargetBinDir'."
            }
        }
    } else {
        if ($PSCmdlet.ShouldProcess($TargetBinDir, 'Re-harden owner-only ACL on existing host bin directory')) {
            & icacls $TargetBinDir /inheritance:r /grant:r "${OwnerPrincipal}:(OI)(CI)(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to harden owner-only ACL on '$TargetBinDir'."
            }
        }
    }

    if ($hasCliSource) {
        if ($hasExistingCli) {
            if ($PSCmdlet.ShouldProcess($backupCliScript, 'Back up existing CLI bundle to antigravity-remote-cli.prev.mjs')) {
                Copy-Item -LiteralPath $destCliScript -Destination $backupCliScript -Force
                & icacls $backupCliScript /inheritance:r /grant:r "${OwnerPrincipal}:(F)" | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "Failed to harden owner-only ACL on '$backupCliScript'."
                }
                Write-Host "[cli] Backed up previous CLI bundle to '$backupCliScript'." -ForegroundColor DarkCyan
            }
        }

        if ($PSCmdlet.ShouldProcess($destCliScript, 'Copy updated CLI bundle and verify syntax with node --check')) {
            Copy-Item -LiteralPath $CliSourcePath -Destination $destCliScript -Force
            & icacls $destCliScript /inheritance:r /grant:r "${OwnerPrincipal}:(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to harden owner-only ACL on '$destCliScript'."
            }
            & $NodeExecutable '--check' $destCliScript
            if ($LASTEXITCODE -ne 0) {
                throw "Installed CLI bundle failed syntax verification (exit code $LASTEXITCODE)."
            }
            Write-Host "[cli] Installed CLI bundle at '$destCliScript'." -ForegroundColor Green
        }
    } else {
        Write-Host "[cli] CLI source bundle not found at '$CliSourcePath'; preserving existing '$destCliScript'." -ForegroundColor DarkCyan
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    $cmdLines = @(
        '@echo off',
        'setlocal',
        'set "NoDefaultCurrentDirectoryInExePath=1"',
        'node "%~dp0antigravity-remote-cli.mjs" %*',
        'exit /b %ERRORLEVEL%'
    )
    $cmdContent = ($cmdLines -join "`r`n") + "`r`n"

    if ($PSCmdlet.ShouldProcess($cmdShimPath, 'Write antigravity-remote.cmd wrapper with owner-only ACL')) {
        [System.IO.File]::WriteAllText($cmdShimPath, $cmdContent, $utf8NoBom)
        & icacls $cmdShimPath /inheritance:r /grant:r "${OwnerPrincipal}:(F)" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to harden owner-only ACL on '$cmdShimPath'."
        }
        Write-Host "[cli] Wrote CMD shim '$cmdShimPath'." -ForegroundColor Green
    }

    $ps1Lines = @(
        '& node (Join-Path $PSScriptRoot ''antigravity-remote-cli.mjs'') @args',
        'exit $LASTEXITCODE'
    )
    $ps1Content = ($ps1Lines -join "`r`n") + "`r`n"

    if ($PSCmdlet.ShouldProcess($ps1ShimPath, 'Write antigravity-remote.ps1 wrapper with owner-only ACL')) {
        [System.IO.File]::WriteAllText($ps1ShimPath, $ps1Content, $utf8NoBom)
        & icacls $ps1ShimPath /inheritance:r /grant:r "${OwnerPrincipal}:(F)" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to harden owner-only ACL on '$ps1ShimPath'."
        }
        Write-Host "[cli] Wrote PowerShell shim '$ps1ShimPath'." -ForegroundColor Green
    }

    # Idempotently append $TargetBinDir to User PATH only (never touch Machine PATH)
    $normalizedTarget = $TargetBinDir.Trim().TrimEnd('\', '/')
    $currentUserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $rawEntries = @()
    if (-not [string]::IsNullOrEmpty($currentUserPath)) {
        $rawEntries = @($currentUserPath -split ';')
    }

    $dedupedEntries = New-Object System.Collections.Generic.List[string]
    $seenEntries = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $alreadyOnPath = $false

    foreach ($entry in $rawEntries) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        $trimmedEntry = $entry.Trim()
        $entryKey = $trimmedEntry.TrimEnd('\', '/')
        if ([string]::IsNullOrWhiteSpace($entryKey)) {
            continue
        }
        if (-not $seenEntries.ContainsKey($entryKey)) {
            $seenEntries[$entryKey] = $true
            [void]$dedupedEntries.Add($trimmedEntry)
        }
        if ([string]::Equals($entryKey, $normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
            $alreadyOnPath = $true
        }
    }

    if (-not $alreadyOnPath) {
        [void]$dedupedEntries.Add($normalizedTarget)
        $newPath = ($dedupedEntries.ToArray() -join ';')
        if ($PSCmdlet.ShouldProcess("User PATH ($normalizedTarget)", "Append '$normalizedTarget' to User PATH")) {
            [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
            $inProcessPath = $false
            if (-not [string]::IsNullOrEmpty($env:Path)) {
                foreach ($procEntry in @($env:Path -split ';')) {
                    if ([string]::IsNullOrWhiteSpace($procEntry)) {
                        continue
                    }
                    $procKey = $procEntry.Trim().TrimEnd('\', '/')
                    if ([string]::Equals($procKey, $normalizedTarget, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $inProcessPath = $true
                        break
                    }
                }
            }
            if (-not $inProcessPath) {
                if ([string]::IsNullOrEmpty($env:Path)) {
                    $env:Path = $normalizedTarget
                } else {
                    $env:Path = "$($env:Path);$normalizedTarget"
                }
            }
            Write-Host "[cli] Appended '$normalizedTarget' to User PATH (open a new shell to run 'antigravity-remote' directly)." -ForegroundColor Green
        }
    } else {
        Write-Host "[cli] '$normalizedTarget' is already present on User PATH." -ForegroundColor DarkCyan
    }
}

if ($UpgradeOnly) {
    $existingTask = $null
    $wasRunning = $false
    if (Get-Command 'Get-ScheduledTask' -ErrorAction SilentlyContinue) {
        $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($existingTask -and $existingTask.State -eq 'Running') {
            $wasRunning = $true
            if ($PSCmdlet.ShouldProcess($taskName, 'Stop running Scheduled Task before binary upgrade')) {
                Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                $deadline = (Get-Date).AddSeconds(10)
                while ((Get-Date) -lt $deadline) {
                    $cur = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                    if (-not $cur -or $cur.State -ne 'Running') {
                        break
                    }
                    Start-Sleep -Milliseconds 300
                }
                Write-Host "[upgrade] Stopped Scheduled Task '$taskName'." -ForegroundColor DarkCyan
            }
        }
    }

    if (-not (Test-Path -LiteralPath $binDir -PathType Container)) {
        if ($PSCmdlet.ShouldProcess($binDir, 'Create host bin directory with owner-only ACL')) {
            New-Item -ItemType Directory -Path $binDir -Force | Out-Null
            & icacls $binDir /inheritance:r /grant:r "${principal}:(OI)(CI)(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to harden owner-only ACL on '$binDir'."
            }
        }
    } else {
        if ($PSCmdlet.ShouldProcess($binDir, 'Re-harden owner-only ACL on existing host bin directory')) {
            & icacls $binDir /inheritance:r /grant:r "${principal}:(OI)(CI)(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to harden owner-only ACL on '$binDir'."
            }
        }
    }

    if (Test-Path -LiteralPath $destScript -PathType Leaf) {
        if ($PSCmdlet.ShouldProcess($backupScript, 'Back up existing Host Daemon bundle to antigravity-remote-host.prev.mjs')) {
            Copy-Item -LiteralPath $destScript -Destination $backupScript -Force
            & icacls $backupScript /inheritance:r /grant:r "${principal}:(F)" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to harden owner-only ACL on '$backupScript'."
            }
            Write-Host "[upgrade] Backed up previous bundle to '$backupScript'." -ForegroundColor DarkCyan
        }
    }

    if ($PSCmdlet.ShouldProcess($destScript, 'Replace Host Daemon bundle only (preserving host-policy.json and daemon-config.json)')) {
        Copy-Item -LiteralPath $resolvedBundle -Destination $destScript -Force
        & icacls $destScript /inheritance:r /grant:r "${principal}:(F)" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to harden owner-only ACL on '$destScript'."
        }
        & $nodeCmd.Source '--check' $destScript
        if ($LASTEXITCODE -ne 0) {
            throw "Upgraded Host Daemon bundle failed syntax verification (exit code $LASTEXITCODE)."
        }
        Write-Host "[upgrade] Replaced '$destScript' (skipped init; preserved host-policy.json, daemon-config.json, and certs/)." -ForegroundColor Green
    }

    if ($existingTask) {
        if ($PSCmdlet.ShouldProcess($taskName, 'Restart Scheduled Task and verify health')) {
            Start-ScheduledTask -TaskName $taskName
            Start-Sleep -Milliseconds 800
            $postTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            if ($postTask) {
                Write-Host "[upgrade] Scheduled Task '$taskName' state: $($postTask.State)." -ForegroundColor Green
            }
        }
    } elseif ($wasRunning) {
        Write-Host "[upgrade] Previous task was running; verify service startup." -ForegroundColor Yellow
    }

    # Optional non-fatal local health probe if daemon-config.json specifies httpsPort
    $daemonConfigPath = Join-Path $resolvedDataDir 'daemon-config.json'
    if (Test-Path -LiteralPath $daemonConfigPath -PathType Leaf) {
        try {
            $cfgRaw = Get-Content -LiteralPath $daemonConfigPath -Raw -Encoding UTF8
            $cfgParsed = $cfgRaw | ConvertFrom-Json
            $probePort = 0
            if ($cfgParsed -and $cfgParsed.PSObject.Properties['httpsPort']) {
                $probePort = [int]$cfgParsed.httpsPort
            }
            if ($probePort -gt 0 -and -not $WhatIfPreference) {
                $healthy = $false
                for ($attempt = 0; $attempt -lt 6; $attempt++) {
                    if (Test-LocalTcpPort -Port $probePort -TimeoutMs 500) {
                        $healthy = $true
                        break
                    }
                    Start-Sleep -Milliseconds 500
                }
                if ($healthy) {
                    Write-Host "[health] Verified local Host Daemon listening on 127.0.0.1:$probePort." -ForegroundColor Green
                } else {
                    Write-Host "[health] Note: 127.0.0.1:$probePort did not respond within 3s (verify task log if HTTPS listener is expected)." -ForegroundColor Yellow
                }
            }
        } catch {
            Write-Host "[health] Skipped daemon-config.json port probe: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    if (-not $SkipPathShim) {
        Install-CliPathShim -TargetBinDir $binDir -CliSourcePath $resolvedCliBundle -NodeExecutable $nodeCmd.Source -OwnerPrincipal $principal -WhatIf:$WhatIfPreference
    }

    Write-Host "[done] Non-destructive Host Daemon upgrade complete." -ForegroundColor Green
    return
}

if ($PSCmdlet.ShouldProcess($resolvedDataDir, 'Create host data and bin directories and harden owner-only ACL')) {
    New-Item -ItemType Directory -Path $resolvedDataDir -Force | Out-Null
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
    & icacls $resolvedDataDir /inheritance:r /grant:r "${principal}:(OI)(CI)(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to harden owner-only ACL on '$resolvedDataDir'."
    }
    & icacls $binDir /inheritance:r /grant:r "${principal}:(OI)(CI)(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to harden owner-only ACL on '$binDir'."
    }
}

if ($PSCmdlet.ShouldProcess($destScript, 'Copy standalone Host Daemon bundle')) {
    Copy-Item -LiteralPath $resolvedBundle -Destination $destScript -Force
    & icacls $destScript /inheritance:r /grant:r "${principal}:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to harden ACL on '$destScript'."
    }
}

$initArgs = @($destScript, 'init', '--data-dir', $resolvedDataDir, '--name', $DisplayName)
if ($UnrestrictedTurbo) {
    $initArgs += '--unrestricted-turbo'
}

if ($PSCmdlet.ShouldProcess($resolvedDataDir, 'Initialize Ed25519 identity and host-policy.json')) {
    $prevErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $nodeCmd.Source @initArgs
        $initExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevErrorAction
    }
    if ($initExitCode -ne 0) {
        throw "Host Daemon 'init' failed with exit code $initExitCode."
    }
}

$grpcEnabledResolved = $false
$grpcPortResolved = 0
if ($EnableGrpc -or $GrpcPort -gt 0) {
    $grpcEnabledResolved = $true
    if ($GrpcPort -gt 0) {
        $grpcPortResolved = $GrpcPort
    } else {
        $grpcPortResolved = 8444
    }
}

if ($HttpsPort -gt 0 -or $grpcEnabledResolved) {
    $daemonConfigPath = Join-Path $resolvedDataDir 'daemon-config.json'
    Assert-SafeInstallerPath -Value $daemonConfigPath -Label 'daemon-config.json' -AllowSpace
    $cfgObj = [ordered]@{}
    if ($HttpsPort -le 0 -and (Test-Path -LiteralPath $daemonConfigPath -PathType Leaf)) {
        try {
            $existingRaw = Get-Content -LiteralPath $daemonConfigPath -Raw -Encoding UTF8
            $existingCfg = $existingRaw | ConvertFrom-Json
            if ($null -ne $existingCfg -and $null -ne $existingCfg.PSObject -and $null -ne $existingCfg.PSObject.Properties) {
                foreach ($prop in $existingCfg.PSObject.Properties) {
                    $cfgObj[$prop.Name] = $prop.Value
                }
            }
        } catch {
            Write-Host "[config] Warning: could not parse existing daemon-config.json; creating a fresh file ($($_.Exception.Message))." -ForegroundColor Yellow
        }
    }
    if ($HttpsPort -gt 0) {
        $certsDir = Join-Path $resolvedDataDir 'certs'
        $cfgObj['httpsHost'] = '0.0.0.0'
        $cfgObj['httpsPort'] = $HttpsPort
        $cfgObj['httpsAdvertiseHost'] = $DisplayName
        $cfgObj['tlsCert'] = (Join-Path $certsDir 'host.crt')
        $cfgObj['tlsKey'] = (Join-Path $certsDir 'host.key')
        $cfgObj['tlsCa'] = (Join-Path $certsDir 'ca.crt')
    }
    if ($grpcEnabledResolved) {
        $cfgObj['grpcEnabled'] = $true
        $cfgObj['grpcPort'] = $grpcPortResolved
    }
    $configDesc = if ($HttpsPort -gt 0 -and $grpcEnabledResolved) {
        "Write daemon-config.json (HTTPS port $HttpsPort, gRPC port $grpcPortResolved)"
    } elseif ($HttpsPort -gt 0) {
        "Write HTTPS mTLS daemon-config.json on port $HttpsPort"
    } else {
        "Write gRPC daemon-config.json on port $grpcPortResolved"
    }
    if ($PSCmdlet.ShouldProcess($daemonConfigPath, $configDesc)) {
        $json = ($cfgObj | ConvertTo-Json -Depth 8) + "`n"
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($daemonConfigPath, $json, $utf8NoBom)
        & icacls $daemonConfigPath /inheritance:r /grant:r "${principal}:(F)" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to harden ACL on '$daemonConfigPath'."
        }
        if ($HttpsPort -gt 0) {
            Write-Host "[https] Configured daemon-config.json for HTTPS mTLS on port $HttpsPort." -ForegroundColor Green
        }
        if ($grpcEnabledResolved) {
            Write-Host "[grpc] Configured daemon-config.json for A2A v1.0 gRPC on port $grpcPortResolved." -ForegroundColor Green
        }
    }
}

if ($grpcEnabledResolved) {
    $grpcRuleName = 'AntiGravity-Remote-gRPC-In-TCP'
    if ($PSCmdlet.ShouldProcess($grpcRuleName, "Ensure inbound Windows Firewall TCP rule for gRPC port $grpcPortResolved")) {
        if ((Get-Command 'Get-NetFirewallRule' -ErrorAction SilentlyContinue) -and (Get-Command 'New-NetFirewallRule' -ErrorAction SilentlyContinue)) {
            try {
                $existingRule = Get-NetFirewallRule -DisplayName $grpcRuleName -ErrorAction SilentlyContinue
                if (-not $existingRule) {
                    New-NetFirewallRule -DisplayName $grpcRuleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort $grpcPortResolved | Out-Null
                    Write-Host "[firewall] Created inbound TCP rule '$grpcRuleName' on port $grpcPortResolved." -ForegroundColor Green
                } else {
                    Write-Host "[firewall] Inbound rule '$grpcRuleName' already exists." -ForegroundColor DarkCyan
                }
            } catch {
                Write-Host "[firewall] Warning: could not create '$grpcRuleName' (run elevated to allow inbound TCP $grpcPortResolved): $($_.Exception.Message)" -ForegroundColor Yellow
                Write-Host "           New-NetFirewallRule -DisplayName '$grpcRuleName' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $grpcPortResolved" -ForegroundColor DarkCyan
            }
        } else {
            Write-Host "[firewall] Note: NetSecurity cmdlets unavailable; allow inbound TCP $grpcPortResolved manually if remote hosts connect over gRPC." -ForegroundColor Yellow
        }
    }
}

if ($RegisterTask) {
    $serveArgs = "`"$destScript`" serve --service --data-dir `"$resolvedDataDir`""
    if ($HttpsPort -gt 0) {
        $serveArgs += " --https-port $HttpsPort"
    }
    if ($PSCmdlet.ShouldProcess($taskName, 'Register current-user Scheduled Task for Host Daemon')) {
        $action = New-ScheduledTaskAction -Execute $nodeCmd.Source -Argument $serveArgs
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $principal
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
        Write-Host "[task] Registered Scheduled Task '$taskName'." -ForegroundColor Green
    }
}

if (-not $SkipPathShim) {
    Install-CliPathShim -TargetBinDir $binDir -CliSourcePath $resolvedCliBundle -NodeExecutable $nodeCmd.Source -OwnerPrincipal $principal -WhatIf:$WhatIfPreference
}

Write-Host "[done] Host Daemon installed at '$destScript'." -ForegroundColor Green
if ($UnrestrictedTurbo) {
    Write-Host "[mode] Initialized in Full Unrestricted Turbo mode (unrestrictedTurbo=true, allowArbitraryCwd=true)." -ForegroundColor Yellow
} else {
    Write-Host "[next] Edit '$resolvedDataDir\host-policy.json' to allowlist workspaces, then run:" -ForegroundColor DarkCyan
}
Write-Host "       node `"$destScript`" pair-token --data-dir `"$resolvedDataDir`" --endpoint <https-url>" -ForegroundColor DarkCyan
