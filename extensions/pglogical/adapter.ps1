#Requires -Version 7.0
<#
.SYNOPSIS
    Builds pglogical (pglogical.dll, pglogical_output.dll, pglogical_create_subscriber.exe,
    and pglogical.control) for Windows x64 against one PostgreSQL major (15-19).

.DESCRIPTION
    Builds 2ndQuadrant/pglogical pinned at tag REL2_4_8
    (commit 9a0e182745885ad0152ea387988c95a483396a81) using an out-of-tree CMake
    build with the Visual Studio ClangCL toolset (clang-cl + MSVC link.exe/CRT).
    Copies the upstream checkout to a disposable working directory, applies the
    guarded Windows compatibility patch (patches/win32-msvc-compat.patch), and
    stages the built binaries and generated pglogical.control into BuildOutputDir.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [string]$BuildOutputDir,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$script:PinnedName = "pglogical"
$script:PinnedUpstreamRepository = "2ndQuadrant/pglogical"
$script:PinnedUpstreamRef = "REL2_4_8"
$script:PinnedUpstreamVersion = "2.4.8"
$script:PinnedUpstreamCommit = "9a0e182745885ad0152ea387988c95a483396a81"
$script:PinnedSqlVersion = "2.4.8"

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for central pglogical build: $PostgreSqlMajor (expected 15-19)."
}

$declarationPath = Join-Path $PSScriptRoot "extension.json"
if (-not (Test-Path -LiteralPath $declarationPath -PathType Leaf)) {
    throw "Extension declaration was not found: $declarationPath"
}
$declaration = Get-Content -LiteralPath $declarationPath -Raw -Encoding utf8 | ConvertFrom-Json
if ($declaration.name -cne $script:PinnedName -or
    $declaration.upstream.repository -cne $script:PinnedUpstreamRepository -or
    $declaration.upstream.ref -cne $script:PinnedUpstreamRef -or
    $declaration.upstream.version -cne $script:PinnedUpstreamVersion -or
    $declaration.upstream.commit -cne $script:PinnedUpstreamCommit -or
    [string]$declaration.packaging.sqlVersion -cne $script:PinnedSqlVersion) {
    throw "extension.json identity does not match the pinned pglogical $($script:PinnedUpstreamVersion) build ($script:PinnedUpstreamCommit)."
}

$actualUpstreamCommit = (& git.exe -C $UpstreamDir rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actualUpstreamCommit -cne $script:PinnedUpstreamCommit) {
    throw "Upstream checkout commit '$actualUpstreamCommit' does not match pinned commit '$script:PinnedUpstreamCommit'."
}

$patchPath = Join-Path $PSScriptRoot "patches\win32-msvc-compat.patch"
$packagingDir = Join-Path $PSScriptRoot "packaging"
if (-not (Test-Path -LiteralPath $patchPath -PathType Leaf)) {
    throw "Windows compatibility patch was not found: $patchPath"
}
if (-not (Test-Path -LiteralPath (Join-Path $packagingDir "CMakeLists.txt") -PathType Leaf)) {
    throw "Out-of-tree CMakeLists.txt was not found under: $packagingDir"
}

$cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
if ($null -eq $cmakeCmd) {
    throw "cmake was not found on PATH."
}

$tempBase = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$workRoot = Join-Path $tempBase ("pglogical-pg" + $PostgreSqlMajor + "-" + [Guid]::NewGuid().ToString("N"))
$srcCopy = Join-Path $workRoot "upstream"
$cmakeBuildDir = Join-Path $workRoot "build"

New-Item -Path $workRoot -ItemType Directory -Force | Out-Null
New-Item -Path $BuildOutputDir -ItemType Directory -Force | Out-Null

try {
    Copy-Item -LiteralPath $UpstreamDir -Destination $srcCopy -Recurse -Force
    $gitMeta = Join-Path $srcCopy ".git"
    if (Test-Path -LiteralPath $gitMeta) {
        Remove-Item -LiteralPath $gitMeta -Recurse -Force
    }

    & git.exe -C $srcCopy apply --ignore-space-change --ignore-whitespace --whitespace=nowarn $patchPath
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply Windows compatibility patch '$patchPath' to upstream pglogical checkout."
    }

    # Detect Visual Studio generator with ClangCL toolset (VS 17 2022 or VS 18 2026).
    $vsGenerator = $null
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere -PathType Leaf) {
        $vsMajor = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property catalog_productLineVersion 2>$null | Out-String).Trim()
        if ($vsMajor -eq "2022") {
            $vsGenerator = "Visual Studio 17 2022"
        } elseif ($vsMajor -eq "18" -or $vsMajor -eq "2026") {
            $vsGenerator = "Visual Studio 18 2026"
        }
    }

    $pgRootForward = $PgRoot -replace '\\', '/'
    $srcCopyForward = $srcCopy -replace '\\', '/'

    $cmakeArgs = @(
        "-S", $packagingDir,
        "-B", $cmakeBuildDir,
        "-A", "x64",
        "-T", "ClangCL",
        "-DPG_ROOT=$pgRootForward",
        "-DPG_MAJOR=$PostgreSqlMajor",
        "-DPGLOGICAL_SOURCE_DIR=$srcCopyForward",
        "-DPGLOGICAL_VERSION=$($script:PinnedUpstreamVersion)",
        "-DARCH=x64",
        "-DCONFIGURATION=Release"
    )
    if ($vsGenerator) {
        $cmakeArgs = @("-G", $vsGenerator) + $cmakeArgs
    }

    Write-Host "[diag] Configuring pglogical $($script:PinnedUpstreamVersion) for PostgreSQL $PostgreSqlMajor with CMake (ClangCL)..."
    & cmake @cmakeArgs
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure failed for pglogical (PG$PostgreSqlMajor)."
    }

    Write-Host "[diag] Building pglogical $($script:PinnedUpstreamVersion) (Release) for PostgreSQL $PostgreSqlMajor..."
    & cmake --build $cmakeBuildDir --config Release --parallel
    if ($LASTEXITCODE -ne 0) {
        throw "CMake build failed for pglogical (PG$PostgreSqlMajor)."
    }

    $releaseDir = Join-Path $cmakeBuildDir "Release"
    $artifacts = @(
        @{ Source = (Join-Path $releaseDir "pglogical.dll"); Name = "pglogical.dll" },
        @{ Source = (Join-Path $releaseDir "pglogical_output.dll"); Name = "pglogical_output.dll" },
        @{ Source = (Join-Path $releaseDir "pglogical_create_subscriber.exe"); Name = "pglogical_create_subscriber.exe" },
        @{ Source = (Join-Path $cmakeBuildDir "generated\pglogical.control"); Name = "pglogical.control" }
    )

    foreach ($art in $artifacts) {
        if (-not (Test-Path -LiteralPath $art.Source -PathType Leaf)) {
            throw "Expected build artifact was not produced: $($art.Source)"
        }
        if ((Get-Item -LiteralPath $art.Source).Length -le 0) {
            throw "Built artifact is empty: $($art.Source)"
        }
        Copy-Item -LiteralPath $art.Source -Destination (Join-Path $BuildOutputDir $art.Name) -Force
    }

    $controlText = Get-Content -LiteralPath (Join-Path $BuildOutputDir "pglogical.control") -Raw -Encoding utf8
    $versionMatches = [regex]::Matches($controlText, "(?m)^\s*default_version\s*=\s*'([^']+)'")
    if ($versionMatches.Count -ne 1 -or $versionMatches[0].Groups[1].Value -cne $script:PinnedSqlVersion) {
        throw "Generated pglogical.control default_version does not match expected sqlVersion '$script:PinnedSqlVersion'."
    }

    Write-Host "Built pinned pglogical $($script:PinnedUpstreamVersion) (SQL $($script:PinnedSqlVersion), 2 DLLs, 1 EXE, generated control) for PostgreSQL $PostgreSqlMajor."
}
finally {
    if (Test-Path -LiteralPath $workRoot) {
        try { Remove-Item -LiteralPath $workRoot -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary pglogical work directory '$workRoot': $_" }
    }
}
