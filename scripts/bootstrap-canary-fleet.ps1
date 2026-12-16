<#
.SYNOPSIS
  One-time human-TTY bootstrap script to transition a Windows AntiGravity-Remote fleet
  onto the two-tier Canary release channel with 15-minute ETag-cached autonomous updates,
  ordered Canary-first fleet rollouts, and owner-selected agentControlPolicy.

.DESCRIPTION
  Designed to run from an interactive human terminal (PowerShell 5.1+ or pwsh 7+) on the
  primary workstation. Rebuilds and installs v4.0.0-canary.1 locally, applies local Hub
  and Host update/policy settings, upgrades paired Windows hosts in
  Canary -> Remotes -> Local order, and configures remote hosts for autonomous self-updates.

.EXAMPLE
  pwsh -NoProfile -File scripts/bootstrap-canary-fleet.ps1 -WhatIf
  pwsh -NoProfile -File scripts/bootstrap-canary-fleet.ps1 -CanaryBrokerUrl "https://ag-remote-broker-canary-<hash>-ue.a.run.app"
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
  [string]$ConfigDir = (Join-Path $HOME '.gemini\config\antigravity-remote'),
  [string]$CanaryHostId = 'd52f1860f737f43c',
  [ValidateSet('canary', 'stable')]
  [string]$Channel = 'canary',
  [ValidateRange(5, 10080)]
  [int]$CheckIntervalMinutes = 15,
  [ValidateSet('standard', 'updates', 'admin', 'unrestricted')]
  [string]$AgentControlPolicy = 'unrestricted',
  [string]$CanaryBrokerUrl = '',
  [string]$StableBrokerUrl = '',
  [switch]$SkipBuild,
  [switch]$SkipLocalInstall,
  [switch]$SkipRemoteUpgrade
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$cliBundle = Join-Path $repoRoot 'dist\antigravity-remote-cli.mjs'
$hostBundle = Join-Path $repoRoot 'dist\antigravity-remote-host.mjs'

function Write-Step([string]$Message) {
  Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Merge-JsonFile {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][hashtable]$Patch
  )
  $obj = @{}
  if (Test-Path -LiteralPath $Path) {
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
      $parsed = $raw | ConvertFrom-Json
      foreach ($p in $parsed.PSObject.Properties) {
        $obj[$p.Name] = $p.Value
      }
    }
  }
  foreach ($k in $Patch.Keys) {
    $obj[$k] = $Patch[$k]
  }
  $parent = Split-Path -Parent $Path
  if ($parent -and -not (Test-Path -LiteralPath $parent)) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
  }
  $json = ($obj | ConvertTo-Json -Depth 12) + "`n"
  $tmp = "$Path.tmp.$([System.Diagnostics.Process]::GetCurrentProcess().Id)"
  [System.IO.File]::WriteAllText($tmp, $json, [System.Text.UTF8Encoding]::new($false))
  Move-Item -Force -LiteralPath $tmp -Destination $Path
}

Write-Host "AntiGravity-Remote Canary Fleet Bootstrap" -ForegroundColor Green
Write-Host "  Repo Root:          $repoRoot"
Write-Host "  Config Dir:         $ConfigDir"
Write-Host "  Channel:            $Channel (poll every ${CheckIntervalMinutes}m, autoApply=true, autoRolloutFleet=true)"
Write-Host "  Canary Probe Host:  $CanaryHostId"
Write-Host "  Agent Control Tier: $AgentControlPolicy"

# 1. Build bundles if needed
if (-not $SkipBuild) {
  Write-Step "Building workspace & standalone bundles"
  if ($PSCmdlet.ShouldProcess($repoRoot, 'npm run build')) {
    Push-Location $repoRoot
    try {
      & npm run build
      if ($LASTEXITCODE -ne 0) { throw "npm run build failed with exit code $LASTEXITCODE" }
    } finally {
      Pop-Location
    }
  }
}

# 2. Install local plugin + HostDaemon/CLI bundles on primary workstation
if (-not $SkipLocalInstall) {
  Write-Step "Installing local plugin & HostDaemon/CLI bundles"
  $installPluginScript = Join-Path $repoRoot 'scripts\install-plugin.ps1'
  $installHostScript = Join-Path $repoRoot 'scripts\install-host-service.ps1'
  $psExe = if (Get-Command pwsh -ErrorAction SilentlyContinue) { 'pwsh' } else { 'powershell' }

  if ($PSCmdlet.ShouldProcess('Local Plugin', "Run $installPluginScript")) {
    & $psExe -NoProfile -File $installPluginScript
    if ($LASTEXITCODE -ne 0) { throw "install-plugin.ps1 failed (exit $LASTEXITCODE)" }
  }
  if ($PSCmdlet.ShouldProcess('Local HostDaemon & CLI', "Run $installHostScript -UpgradeOnly")) {
    & $psExe -NoProfile -File $installHostScript -SourceBundle $hostBundle -CliBundle $cliBundle -UpgradeOnly
    if ($LASTEXITCODE -ne 0) { throw "install-host-service.ps1 -UpgradeOnly failed (exit $LASTEXITCODE)" }
  }
}

# 3. Configure local Hub & Host update-config.json, hub-config.json, and host-policy.json
Write-Step "Configuring local Hub & Host for $Channel channel and agentControlPolicy=$AgentControlPolicy"

$updateConfigPath = Join-Path $ConfigDir 'update-config.json'
$hubConfigPath = Join-Path $ConfigDir 'hub-config.json'
$hostPolicyPath = Join-Path $ConfigDir 'host-policy.json'

if ($PSCmdlet.ShouldProcess($updateConfigPath, "Configure update channel=$Channel, interval=${CheckIntervalMinutes}m, autoApply=true, autoRolloutFleet=true")) {
  Merge-JsonFile -Path $updateConfigPath -Patch @{
    schemaVersion        = 1
    channel              = $Channel
    autoCheck            = $true
    autoApply            = $true
    checkIntervalMinutes = $CheckIntervalMinutes
    checkIntervalHours   = [Math]::Max(1, [int][Math]::Round($CheckIntervalMinutes / 60.0))
    autoRolloutFleet     = $true
    canaryHostId         = $CanaryHostId
    updatePlugin         = $true
    updateHostDaemon     = $true
    updateCli            = $true
  }
}

if ($PSCmdlet.ShouldProcess($hubConfigPath, "Set agentControlPolicy=$AgentControlPolicy and channel broker URLs")) {
  $hubPatch = @{ agentControlPolicy = $AgentControlPolicy }
  if ($CanaryBrokerUrl -or $StableBrokerUrl) {
    $brokerMap = @{}
    if ($CanaryBrokerUrl) { $brokerMap['canary'] = $CanaryBrokerUrl }
    if ($StableBrokerUrl) { $brokerMap['stable'] = $StableBrokerUrl }
    $hubPatch['brokerUrlsByChannel'] = $brokerMap
  }
  Merge-JsonFile -Path $hubConfigPath -Patch $hubPatch
}

if (Test-Path -LiteralPath $hostPolicyPath) {
  if ($PSCmdlet.ShouldProcess($hostPolicyPath, "Set local host-policy.json agentControlPolicy=$AgentControlPolicy")) {
    Merge-JsonFile -Path $hostPolicyPath -Patch @{
      agentControlPolicy = $AgentControlPolicy
    }
  }
}

# 4. Restart Local Hub so updated hub-config.json & update-config.json take effect immediately
Write-Step "Restarting Local Hub Daemon"
if ($PSCmdlet.ShouldProcess('Local Hub Daemon', 'Restart via CLI')) {
  & node $cliBundle hub stop 2>$null | Out-Null
  & node $cliBundle hub start
}

# 5. Roll out new bundles to paired remote hosts (Canary first -> remaining remotes) and apply remote Canary config
if (-not $SkipRemoteUpgrade) {
  Write-Step "Rolling out bundles to remote fleet (Canary host: $CanaryHostId)"
  if ($PSCmdlet.ShouldProcess('Remote Fleet', "hosts upgrade --all --canary $CanaryHostId --skip-local")) {
    & node $cliBundle hosts upgrade --all --canary $CanaryHostId --source-host $hostBundle --source-cli $cliBundle --skip-local
    if ($LASTEXITCODE -ne 0) {
      Write-Warning "Rolling upgrade returned exit code $LASTEXITCODE. Review logs above before continuing."
    }
  }

  $knownHostsPath = Join-Path $ConfigDir 'known-hosts.json'
  if (Test-Path -LiteralPath $knownHostsPath) {
    $kh = Get-Content -LiteralPath $knownHostsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($h in ($kh.hosts | ForEach-Object { $_ })) {
      $sshTransport = @($h.transport) + @($h.transports) + @($h.fallbackTransports) |
        Where-Object { $_ -and $_.kind -eq 'ssh-stdio' } |
        Select-Object -First 1
      if (-not $sshTransport) { continue }
      $sshTarget = if ($sshTransport.sshAlias) { $sshTransport.sshAlias } else { $sshTransport.endpoint }
      Write-Step "Configuring autonomous $Channel self-updater & agentControlPolicy=$AgentControlPolicy on $($h.displayName) ($sshTarget)"
      $remoteScript = @"
`$ErrorActionPreference = 'Stop'
`$cfgDir = Join-Path `$HOME '.gemini\config\antigravity-remote'
function Set-JsonKey(`$p, `$patch) {
  `$o = @{}
  if (Test-Path -LiteralPath `$p) {
    `$parsed = Get-Content -LiteralPath `$p -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach (`$prop in `$parsed.PSObject.Properties) { `$o[`$prop.Name] = `$prop.Value }
  }
  foreach (`$k in `$patch.Keys) { `$o[`$k] = `$patch[`$k] }
  [System.IO.File]::WriteAllText(`$p, (`$o | ConvertTo-Json -Depth 12) + "`n", [System.Text.UTF8Encoding]::new(`$false))
}
Set-JsonKey (Join-Path `$cfgDir 'update-config.json') @{
  schemaVersion = 1; repo = 'radux-technologies/AntiGravity-Remote'; channel = '$Channel';
  autoCheck = `$true; autoApply = `$true; checkIntervalMinutes = $CheckIntervalMinutes;
  checkIntervalHours = 1; autoRolloutFleet = `$false; updatePlugin = `$true; updateHostDaemon = `$true; updateCli = `$true
}
Set-JsonKey (Join-Path `$cfgDir 'hub-config.json') @{ agentControlPolicy = '$AgentControlPolicy' }
`$hp = Join-Path `$cfgDir 'host-policy.json'
if (Test-Path -LiteralPath `$hp) { Set-JsonKey `$hp @{ agentControlPolicy = '$AgentControlPolicy' } }
Write-Output 'REMOTE_CANARY_CONFIGURED'
"@
      $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($remoteScript))
      if ($PSCmdlet.ShouldProcess($h.displayName, "Apply remote Canary config over SSH ($sshTarget)")) {
        & ssh -o BatchMode=yes -o ClearAllForwardings=yes -o ForwardAgent=no -- $sshTarget "powershell -NoProfile -NonInteractive -EncodedCommand $encoded"
      }
    }
  }
}

Write-Host "`nBootstrap complete!" -ForegroundColor Green
Write-Host @"

One-time cloud CI/CD setup steps (run once from your interactive terminal):
  1. Ensure the Stable GCP stack is deployed (creates the shared VPC, subnet, and Artifact Registry),
     then initialize the isolated pure-GCP Canary Pulumi stack (Track A only, shares Stable VPC):
       cd deploy/pulumi
       pulumi stack init canary
       pulumi config set channel canary
       pulumi config set deployHeadscale false
       pulumi config set shareNetworkWithStable true
       pulumi config set gcpProjectId <YOUR_GCP_PROJECT_ID>
       pulumi config set allowedEmails '["you@example.com"]'
       pulumi config set googleClientId <YOUR_GOOGLE_CLIENT_ID>
       pulumi config set --secret googleClientSecret <YOUR_GOOGLE_CLIENT_SECRET>
       pulumi up

  2. Inspect the exported OAuth redirect URIs and add every URI to your Google Cloud OAuth 2.0 Web Client:
       pulumi stack output oauthRedirectUris --json
     (includes https://ag-remote-broker-canary-<hash>-ue.a.run.app/v1/auth/callback)

  3. Configure GitHub Actions repository variables & secrets (keyless GCP WIF — zero long-lived SA keys):
       gh variable set GCP_PROJECT_ID --body "<YOUR_GCP_PROJECT_ID>"
       gh variable set GCP_REGION --body "europe-west2"
       gh variable set GCP_WORKLOAD_IDENTITY_PROVIDER --body "projects/<NUM>/locations/global/workloadIdentityPools/<POOL>/providers/<PROVIDER>"
       gh variable set GCP_SERVICE_ACCOUNT --body "ag-remote-ci@<YOUR_GCP_PROJECT_ID>.iam.gserviceaccount.com"
       gh secret set PULUMI_ACCESS_TOKEN
"@
