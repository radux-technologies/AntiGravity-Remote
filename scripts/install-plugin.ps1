#requires -Version 7.0
<#
.SYNOPSIS
    Validates and syncs the antigravity-remote plugin into the global Antigravity plugins directory.

.DESCRIPTION
    Mirrors the Git-tracked antigravity-remote plugin bundle into the shared global Antigravity
    configuration directory (discovered by both Antigravity App 2.0 and CLI 'agy'), never
    modifies ~/.gemini/config/config.json, enforces zero node_modules and pre-built bundle
    completeness, and runs 'agy plugin validate --strict' on both source and installed target.

.PARAMETER SourceDir
    Path to the repository plugin directory. Defaults to '<repo>\plugins\antigravity-remote'.

.PARAMETER TargetDir
    Path to the global Antigravity plugin target directory.
    Defaults to '$HOME\.gemini\config\plugins\antigravity-remote'.

.PARAMETER Rebuild
    Runs 'npm run build' in the repository root before pre-sync validation and mirroring (honors -WhatIf).

.PARAMETER SkipValidate
    Skips 'agy plugin validate --strict' checks before and after syncing.

.EXAMPLE
    pwsh -NoProfile -File scripts/install-plugin.ps1

.EXAMPLE
    pwsh -NoProfile -File scripts/install-plugin.ps1 -Rebuild

.EXAMPLE
    pwsh -NoProfile -File scripts/install-plugin.ps1 -Rebuild -WhatIf
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$SourceDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'plugins\antigravity-remote'),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$TargetDir = (Join-Path $HOME '.gemini\config\plugins\antigravity-remote'),

    [Parameter()]
    [switch]$Rebuild,

    [Parameter()]
    [switch]$SkipValidate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-NormalizedPath {
    param([Parameter(Mandatory)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    return $full.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
}

function Invoke-StrictValidation {
    param(
        [Parameter(Mandatory)][string]$PluginPath,
        [Parameter(Mandatory)][string]$StageLabel
    )

    $agyCmd = Get-Command 'agy' -ErrorAction SilentlyContinue
    if (-not $agyCmd) {
        throw "Antigravity CLI ('agy') was not found on PATH. Install 'agy' or pass -SkipValidate to bypass strict validation."
    }

    Write-Host "[validate] Running strict plugin validation ($StageLabel): $PluginPath" -ForegroundColor Cyan
    & $agyCmd.Source plugin validate --strict $PluginPath
    if ($LASTEXITCODE -ne 0) {
        throw "Strict plugin validation failed ($StageLabel) for '$PluginPath' with exit code $LASTEXITCODE."
    }
    Write-Host "[validate] Passed strict validation ($StageLabel)." -ForegroundColor Green
}

function Test-IsSymlinkOrJunction {
    param([Parameter(Mandatory)][System.IO.FileSystemInfo]$Item)
    if ($Item.LinkType -in @('SymbolicLink', 'Junction')) {
        return $true
    }
    if (-not [string]::IsNullOrEmpty($Item.LinkTarget)) {
        return $true
    }
    return $false
}

function Assert-NoReparsePoint {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Label
    )
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (Test-IsSymlinkOrJunction -Item $item) {
            throw "Security guard triggered: $Label ('$Path') is a symlink or junction (ReparsePoint)."
        }
    }
}

try {
    $repoRoot = Resolve-NormalizedPath -Path (Split-Path -Parent $PSScriptRoot)
    $resolvedSource = Resolve-NormalizedPath -Path $SourceDir
    $resolvedTarget = Resolve-NormalizedPath -Path $TargetDir

    Assert-NoReparsePoint -Path $resolvedSource -Label 'SourceDir'
    Assert-NoReparsePoint -Path $resolvedTarget -Label 'TargetDir'

    # --- Safety Guards ---
    $targetLeaf = Split-Path -Path $resolvedTarget -Leaf
    if ([string]::IsNullOrWhiteSpace($targetLeaf)) {
        throw "Refusing to install into an empty or root target path: '$resolvedTarget'."
    }

    if ($targetLeaf -ieq 'swarm' -or $targetLeaf -ieq 'council-swarm') {
        throw "Safety guard triggered: refusing to overwrite sibling plugin directory '$targetLeaf' ('$resolvedTarget')."
    }

    if ($targetLeaf -ieq 'plugins' -or $targetLeaf -ieq 'config' -or $targetLeaf -ieq 'config.json') {
        throw "Safety guard triggered: target path '$resolvedTarget' points to a protected configuration container."
    }

    if ($resolvedSource -ieq $resolvedTarget) {
        throw "Safety guard triggered: SourceDir and TargetDir resolve to the same path ('$resolvedSource')."
    }

    if (-not (Test-Path -LiteralPath $resolvedSource -PathType Container)) {
        throw "Source plugin directory does not exist: '$resolvedSource'."
    }

    $sourceManifest = Join-Path $resolvedSource 'plugin.json'
    if (-not (Test-Path -LiteralPath $sourceManifest -PathType Leaf)) {
        throw "Source directory does not contain 'plugin.json': '$resolvedSource'."
    }

    # --- Optional Step 0: Rebuild All Bundles (-Rebuild) ---
    if ($Rebuild) {
        $npmCmd = Get-Command 'npm.cmd' -ErrorAction SilentlyContinue
        if (-not $npmCmd) {
            $npmCmd = Get-Command 'npm' -ErrorAction SilentlyContinue
        }
        if (-not $npmCmd) {
            throw "Node.js 'npm' was not found on PATH. Install Node.js/npm to run -Rebuild."
        }

        if ($PSCmdlet.ShouldProcess($repoRoot, "Rebuild all plugin and daemon bundles via 'npm run build'")) {
            Write-Host "[build] Running 'npm run build' in '$repoRoot'..." -ForegroundColor Cyan
            Push-Location -LiteralPath $repoRoot
            try {
                $LASTEXITCODE = 0
                & $npmCmd.Source run build
                if ($LASTEXITCODE -ne 0) {
                    throw "Build failed in '$repoRoot' with exit code $LASTEXITCODE."
                }
            }
            finally {
                Pop-Location
            }
            Write-Host '[build] Built all bundles cleanly.' -ForegroundColor Green
        }
    }

    # --- Pre-Sync Source Sanity Checks ---
    $nodeModulesDirs = @(Get-ChildItem -LiteralPath $resolvedSource -Directory -Recurse -Filter 'node_modules')
    if ($nodeModulesDirs.Count -gt 0) {
        $relPaths = ($nodeModulesDirs | ForEach-Object { [System.IO.Path]::GetRelativePath($resolvedSource, $_.FullName) }) -join ', '
        throw "Safety guard triggered: refusing to sync '$resolvedSource' because 'node_modules' directories exist inside the plugin bundle ($relPaths)."
    }

    $sourceReparse = @(Get-ChildItem -LiteralPath $resolvedSource -Force -Recurse | Where-Object {
        Test-IsSymlinkOrJunction -Item $_
    })
    if ($sourceReparse.Count -gt 0) {
        $relPaths = ($sourceReparse | ForEach-Object { [System.IO.Path]::GetRelativePath($resolvedSource, $_.FullName) }) -join ', '
        throw "Security guard triggered: symlink/junction ReparsePoint entries detected inside '$resolvedSource' ($relPaths)."
    }

    $nodeCmd = Get-Command 'node' -ErrorAction SilentlyContinue
    if ($nodeCmd) {
        foreach ($mjsFile in @(Get-ChildItem -LiteralPath $resolvedSource -File -Recurse -Filter '*.mjs')) {
            & $nodeCmd.Source '--check' $mjsFile.FullName
            if ($LASTEXITCODE -ne 0) {
                throw "Plugin JS bundle syntax check failed for '$($mjsFile.FullName)' (exit code $LASTEXITCODE)."
            }
        }
    }

    $requiredFiles = @(
        'mcp\remote_hub\server.mjs',
        'mcp\remote_hub\local-hub.mjs',
        'mcp\remote_hub\dist\fleet.html',
        'sidecars\fleet_board\sidecar.json',
        'sidecars\fleet_board\main.mjs',
        'sidecars\fleet_board\index.html',
        'sidecars\fleet_board\app.js',
        'sidecars\fleet_board\styles.css'
    )
    $missingOrEmpty = [System.Collections.Generic.List[string]]::new()
    foreach ($rel in $requiredFiles) {
        $full = Join-Path $resolvedSource $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            [void]$missingOrEmpty.Add("$rel (missing)")
        }
        elseif ((Get-Item -LiteralPath $full).Length -le 0) {
            [void]$missingOrEmpty.Add("$rel (empty)")
        }
    }
    if ($missingOrEmpty.Count -gt 0) {
        $details = $missingOrEmpty -join ', '
        if ($Rebuild -and $WhatIfPreference) {
            Write-Warning "Pre-built artifact check found missing/empty files ($details); build was skipped due to -WhatIf."
        }
        else {
            throw "Pre-sync sanity check failed: required bundle(s) missing or empty under '$resolvedSource': $details. Pass -Rebuild to compile them."
        }
    }

    # --- Step 1: Pre-Sync Strict Validation of Source ---
    if (-not $SkipValidate) {
        Invoke-StrictValidation -PluginPath $resolvedSource -StageLabel 'source'
    }
    else {
        Write-Warning 'Skipping pre-sync validation because -SkipValidate was specified.'
    }

    # --- Step 2: Clean Mirror (SourceDir -> TargetDir) ---
    Write-Host "[sync] Mirroring '$resolvedSource' -> '$resolvedTarget'" -ForegroundColor Cyan

    $sourceDirs = @(Get-ChildItem -LiteralPath $resolvedSource -Directory -Recurse)
    $sourceFiles = @(Get-ChildItem -LiteralPath $resolvedSource -File -Recurse)

    $sourceDirSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dir in $sourceDirs) {
        [void]$sourceDirSet.Add([System.IO.Path]::GetRelativePath($resolvedSource, $dir.FullName))
    }

    $sourceFileSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $sourceFiles) {
        [void]$sourceFileSet.Add([System.IO.Path]::GetRelativePath($resolvedSource, $file.FullName))
    }

    if (-not (Test-Path -LiteralPath $resolvedTarget -PathType Container)) {
        if ($PSCmdlet.ShouldProcess($resolvedTarget, 'Create global plugin target directory')) {
            New-Item -ItemType Directory -Path $resolvedTarget -Force | Out-Null
        }
    }
    else {
        foreach ($targetFile in @(Get-ChildItem -LiteralPath $resolvedTarget -File -Recurse)) {
            $rel = [System.IO.Path]::GetRelativePath($resolvedTarget, $targetFile.FullName)
            if (-not $sourceFileSet.Contains($rel)) {
                if ($PSCmdlet.ShouldProcess($targetFile.FullName, 'Remove stale file from plugin target directory')) {
                    Remove-Item -LiteralPath $targetFile.FullName -Force
                }
            }
        }
        $existingTargetDirs = @(
            Get-ChildItem -LiteralPath $resolvedTarget -Directory -Recurse |
                Sort-Object { $_.FullName.Length } -Descending
        )
        foreach ($targetSubDir in $existingTargetDirs) {
            $rel = [System.IO.Path]::GetRelativePath($resolvedTarget, $targetSubDir.FullName)
            if (-not $sourceDirSet.Contains($rel) -and (Test-Path -LiteralPath $targetSubDir.FullName)) {
                if ($PSCmdlet.ShouldProcess($targetSubDir.FullName, 'Remove stale directory from plugin target directory')) {
                    Remove-Item -LiteralPath $targetSubDir.FullName -Recurse -Force
                }
            }
        }
    }

    foreach ($dir in $sourceDirs) {
        $destDir = Join-Path $resolvedTarget ([System.IO.Path]::GetRelativePath($resolvedSource, $dir.FullName))
        if (-not (Test-Path -LiteralPath $destDir -PathType Container)) {
            if ($PSCmdlet.ShouldProcess($destDir, 'Create plugin subdirectory')) {
                New-Item -ItemType Directory -Path $destDir -Force | Out-Null
            }
        }
    }

    $copiedCount = 0
    foreach ($file in $sourceFiles) {
        $rel = [System.IO.Path]::GetRelativePath($resolvedSource, $file.FullName)
        $destFile = Join-Path $resolvedTarget $rel
        $destParent = Split-Path -Path $destFile -Parent
        if ($PSCmdlet.ShouldProcess($destFile, "Copy plugin file '$rel'")) {
            if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
                New-Item -ItemType Directory -Path $destParent -Force | Out-Null
            }
            Copy-Item -LiteralPath $file.FullName -Destination $destFile -Force
            $copiedCount++
        }
    }

    if (-not $WhatIfPreference) {
        Write-Host "[sync] Synced $copiedCount plugin file(s) to '$resolvedTarget'." -ForegroundColor Green
    }

    # --- Step 3: Post-Sync Strict Validation of Installed Target ---
    if (-not $SkipValidate) {
        if ($PSCmdlet.ShouldProcess($resolvedTarget, "Validate installed plugin with 'agy plugin validate --strict'")) {
            Invoke-StrictValidation -PluginPath $resolvedTarget -StageLabel 'installed target'
        }
    }

    Write-Host '[done] antigravity-remote installation workflow completed.' -ForegroundColor Green
    if (-not $WhatIfPreference) {
        Write-Host "[tip] Open Antigravity Customizations -> Plugins -> AntiGravity Remote to toggle the optional 'antigravity-remote/fleet_board' Live SSE Sidecar (never hand-edit ~/.gemini/config/config.json)." -ForegroundColor DarkCyan
    }
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
