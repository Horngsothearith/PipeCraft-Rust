#requires -Version 5.1
[CmdletBinding()]
param(
    [switch] $SkipCargoBuild,
    [string] $Version,
    [string] $OutputDir,
    [string] $IsccPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$studioDir = $PSScriptRoot
$repoRoot = (Get-Item -LiteralPath (Join-Path $studioDir '..\..')).FullName
$cargoToml = Join-Path $repoRoot 'Cargo.toml'
$issPath = Join-Path $studioDir 'PipeCraftStudio.iss'
$exePath = Join-Path $repoRoot 'target\release\PipeCraft-Rust.exe'

if ([string]::IsNullOrWhiteSpace($Version)) {
    $inWorkspacePackage = $false
    foreach ($line in Get-Content -LiteralPath $cargoToml) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[(.+)\]$') {
            $inWorkspacePackage = ($matches[1] -eq 'workspace.package')
            continue
        }
        if ($inWorkspacePackage -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
            $Version = $matches[1]
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Could not read [workspace.package].version from $cargoToml."
    }
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot 'dist'
}
$OutputDir = [IO.Path]::GetFullPath($OutputDir)

if (-not $SkipCargoBuild) {
    Push-Location $repoRoot
    try {
        & cargo build --locked --release -p pipecraft-app
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed with exit code $LASTEXITCODE."
        }
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) {
    throw "Missing release binary at $exePath. Run without -SkipCargoBuild or build pipecraft-app first."
}

$resolvedIscc = $null
if (-not [string]::IsNullOrWhiteSpace($IsccPath)) {
    if (-not (Test-Path -LiteralPath $IsccPath -PathType Leaf)) {
        throw "ISCC.exe not found at specified path: $IsccPath"
    }
    $resolvedIscc = (Get-Item -LiteralPath $IsccPath).FullName
} else {
    $cmd = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
    if ($cmd) {
        $resolvedIscc = $cmd.Source
    } else {
        $candidates = @(
            (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
            (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
            (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
        )
        foreach ($candidate in $candidates) {
            if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
                $resolvedIscc = $candidate
                break
            }
        }
    }
}

if (-not $resolvedIscc) {
    throw 'Inno Setup 6 (ISCC.exe) was not found. Install it with: winget install --id JRSoftware.InnoSetup --exact --scope user'
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

& $resolvedIscc "/DMyAppVersion=$Version" "/DSourceExe=$exePath" "/O$OutputDir" $issPath
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup compiler failed with exit code $LASTEXITCODE."
}

$installerName = "PipeCraft-Studio-Setup-$Version-x64.exe"
$installerPath = Join-Path $OutputDir $installerName
if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {
    throw "Expected installer was not produced at $installerPath"
}

$hash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash.ToLowerInvariant()
$shaPath = "$installerPath.sha256"
[IO.File]::WriteAllText($shaPath, "$hash  $installerName`n", [Text.UTF8Encoding]::new($false))

$size = (Get-Item -LiteralPath $installerPath).Length
Write-Output "Installer built: $installerPath"
Write-Output "Size: $size bytes"
Write-Output "SHA256: $hash"
Write-Output "Checksum file: $shaPath"
