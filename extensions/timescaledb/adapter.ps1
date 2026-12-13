#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the TimescaleDB (Apache-2.0 edition) PostgreSQL extension DLLs and
    generated SQL/control files for one PostgreSQL major (16-18).

.DESCRIPTION
    Builds timescale/timescaledb pinned at tag 2.32.3
    (commit f2bbceb0e54830c7927f1f904e95bb5c15200538) using CMake + MSVC with
    -DAPACHE_ONLY=1 permanently enforced so that no Timescale License (TSL)
    source code or binaries (timescaledb-tsl-*.dll) are ever compiled or staged.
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

. (Join-Path $PSScriptRoot '..\..\scripts\msvc-direct-build.ps1')

$script:PinnedName = "timescaledb"
$script:PinnedUpstreamRepository = "timescale/timescaledb"
$script:PinnedUpstreamRef = "2.32.3"
$script:PinnedUpstreamVersion = "2.32.3"
$script:PinnedUpstreamCommit = "f2bbceb0e54830c7927f1f904e95bb5c15200538"
$script:PinnedSqlVersion = "2.32.3"
$script:ExpectedSqlFileCount = 80

if ($PostgreSqlMajor -notin @(16, 17, 18)) {
    throw "Unsupported PostgreSQL major for central timescaledb build: $PostgreSqlMajor (expected 16-18)."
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
    throw "extension.json identity does not match the pinned timescaledb $($script:PinnedUpstreamVersion) Apache-only build ($script:PinnedUpstreamCommit)."
}

$actualUpstreamCommit = (& git.exe -C $UpstreamDir rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $actualUpstreamCommit -cne $script:PinnedUpstreamCommit) {
    throw "Upstream checkout commit '$actualUpstreamCommit' does not match pinned commit '$script:PinnedUpstreamCommit'."
}

$pgBin = Join-Path $PgRoot "bin"
$pgConfig = Join-Path $pgBin "pg_config.exe"
if (-not (Test-Path -LiteralPath $pgConfig -PathType Leaf)) {
    throw "Expected pg_config.exe was not found: $pgConfig"
}
$env:PATH = "$pgBin;$env:PATH"

$cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
if ($null -eq $cmakeCmd) {
    throw "cmake was not found on PATH."
}
$cmakeVersionLines = @(& cmake --version 2>&1)
$cmakeExit = $LASTEXITCODE
$cmakeFirstLine = ""
foreach ($line in $cmakeVersionLines) {
    if ($null -ne $line) {
        $trimmed = "$line".Trim()
        if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
            $cmakeFirstLine = $trimmed
            break
        }
    }
}
Write-Host "[diag] cmake --version (exit=$cmakeExit): $cmakeFirstLine"

$tempBase = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$cmakeBuildDir = Join-Path $tempBase ("timescaledb-cmake-pg" + $PostgreSqlMajor + "-" + [Guid]::NewGuid().ToString("N"))
New-Item -Path $cmakeBuildDir -ItemType Directory -Force | Out-Null
New-Item -Path $BuildOutputDir -ItemType Directory -Force | Out-Null

$pgConfigForward = $pgConfig -replace '\\', '/'
$pgRootForward = $PgRoot -replace '\\', '/'

# -DAPACHE_ONLY=1 is permanently fixed here so future pin updates cannot drop it.
$commonArgs = @(
    "-S", $UpstreamDir,
    "-B", $cmakeBuildDir,
    "-DAPACHE_ONLY:BOOL=ON",
    "-DREGRESS_CHECKS=OFF",
    "-DTAP_CHECKS=OFF",
    "-DASSERTIONS=OFF",
    "-DWARNINGS_AS_ERRORS=OFF",
    "-DPG_CONFIG=$pgConfigForward",
    "-DCMAKE_PREFIX_PATH=$pgRootForward"
)

try {
    $vsVersion = Resolve-VswhereProperty -Property "installationVersion"
    if (-not [string]::IsNullOrWhiteSpace($vsVersion)) {
        if ($vsVersion -notmatch '^(\d+)\.') {
            throw "Could not parse Visual Studio major version from vswhere output: '$vsVersion'."
        }

        $vsMajor = [int]$Matches[1]
        $generatorMap = @{
            17 = "Visual Studio 17 2022"
            18 = "Visual Studio 18 2026"
        }
        if (-not $generatorMap.ContainsKey($vsMajor)) {
            $supported = ($generatorMap.Keys | Sort-Object) -join ", "
            throw "Unsupported Visual Studio major version $vsMajor (detected '$vsVersion'); supported major versions: $supported."
        }

        $generator = $generatorMap[$vsMajor]
        Write-Host "[diag] Configuring timescaledb (APACHE_ONLY=1) with CMake generator: '$generator' (-A x64)"
        & cmake @commonArgs -G $generator -A x64
        if ($LASTEXITCODE -ne 0) {
            throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using generator '$generator'."
        }

        $cmakeCachePath = Join-Path $cmakeBuildDir "CMakeCache.txt"
        $cmakeCacheText = Get-Content -LiteralPath $cmakeCachePath -Raw -Encoding utf8
        if ($cmakeCacheText -notmatch '(?m)^APACHE_ONLY:(?:BOOL|UNINITIALIZED)=(?:ON|1|TRUE)\r?$') {
            throw "CMakeCache.txt did not confirm APACHE_ONLY=ON; refusing to build."
        }

        & cmake --build $cmakeBuildDir --config Release
        if ($LASTEXITCODE -ne 0) {
            throw "CMake build failed for PostgreSQL $PostgreSqlMajor."
        }
    } else {
        [void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe"))

        $ninjaCmd = Get-Command ninja -ErrorAction SilentlyContinue
        $fallbackGenerator = if ($null -ne $ninjaCmd) { "Ninja" } else { "NMake Makefiles" }
        Write-Host "[diag] Using fallback CMake generator: '$fallbackGenerator'"

        & cmake @commonArgs -G $fallbackGenerator "-DCMAKE_BUILD_TYPE=Release"
        if ($LASTEXITCODE -ne 0) {
            throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
        }

        $cmakeCachePath = Join-Path $cmakeBuildDir "CMakeCache.txt"
        $cmakeCacheText = Get-Content -LiteralPath $cmakeCachePath -Raw -Encoding utf8
        if ($cmakeCacheText -notmatch '(?m)^APACHE_ONLY:(?:BOOL|UNINITIALIZED)=(?:ON|1|TRUE)\r?$') {
            throw "CMakeCache.txt did not confirm APACHE_ONLY=ON; refusing to build."
        }

        & cmake --build $cmakeBuildDir --config Release
        if ($LASTEXITCODE -ne 0) {
            throw "CMake build failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
        }
    }

    # Verify zero TSL artifacts were produced anywhere in the CMake build tree.
    $tslArtifacts = @(Get-ChildItem -LiteralPath $cmakeBuildDir -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -imatch '(?:^|[-_])tsl(?:[-_.]|$)' -and
            $_.Extension -in @('.dll', '.lib', '.exp', '.pdb', '.obj')
        })
    if ($tslArtifacts.Count -gt 0) {
        $foundList = ($tslArtifacts | ForEach-Object { $_.FullName }) -join ", "
        throw "TSL build artifacts were unexpectedly produced under APACHE_ONLY=1: $foundList"
    }

    $loaderCandidates = @(
        (Join-Path $cmakeBuildDir "src\loader\Release\timescaledb.dll"),
        (Join-Path $cmakeBuildDir "src\loader\timescaledb.dll")
    )
    $builtLoaderDll = $null
    foreach ($candidate in $loaderCandidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $builtLoaderDll = $candidate
            break
        }
    }
    if ($null -eq $builtLoaderDll) {
        throw "Expected loader DLL timescaledb.dll was not produced under $cmakeBuildDir\src\loader."
    }

    $versionedDllName = "timescaledb-$($script:PinnedUpstreamVersion).dll"
    $versionedCandidates = @(
        (Join-Path $cmakeBuildDir ("src\Release\" + $versionedDllName)),
        (Join-Path $cmakeBuildDir ("src\" + $versionedDllName))
    )
    $builtVersionedDll = $null
    foreach ($candidate in $versionedCandidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $builtVersionedDll = $candidate
            break
        }
    }
    if ($null -eq $builtVersionedDll) {
        throw "Expected versioned DLL $versionedDllName was not produced under $cmakeBuildDir\src."
    }

    # Diagnostic check of DLL dependencies when dumpbin is available
    $dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
    if ($null -ne $dumpbin) {
        foreach ($dllPath in @($builtLoaderDll, $builtVersionedDll)) {
            $deps = @(& $dumpbin.Source /nologo /dependents $dllPath 2>&1)
            Write-Host "[diag] dumpbin /dependents $(Split-Path -Leaf $dllPath):"
            foreach ($line in $deps) {
                $t = "$line".Trim()
                if ($t -match '\.dll$' -or $t -match '^Image has') {
                    Write-Host "  $t"
                }
            }
        }
    }

    $builtControl = Join-Path $cmakeBuildDir "timescaledb.control"
    if (-not (Test-Path -LiteralPath $builtControl -PathType Leaf)) {
        throw "Expected timescaledb.control was not produced: $builtControl"
    }
    $controlText = Get-Content -LiteralPath $builtControl -Raw -Encoding utf8
    $versionMatches = [regex]::Matches($controlText, "(?m)^\s*default_version\s*=\s*'([^']+)'")
    if ($versionMatches.Count -ne 1 -or $versionMatches[0].Groups[1].Value -cne $script:PinnedSqlVersion) {
        throw "Generated timescaledb.control default_version does not match expected sqlVersion '$script:PinnedSqlVersion'."
    }
    $expectedModulePath = "`$libdir/timescaledb-$($script:PinnedUpstreamVersion)"
    $moduleMatches = [regex]::Matches($controlText, "(?m)^\s*module_pathname\s*=\s*'([^']+)'")
    if ($moduleMatches.Count -ne 1 -or $moduleMatches[0].Groups[1].Value -cne $expectedModulePath) {
        throw "Generated timescaledb.control module_pathname does not match expected '$expectedModulePath'."
    }

    $sqlBuildDir = Join-Path $cmakeBuildDir "sql"
    $installSqlName = "timescaledb--$($script:PinnedSqlVersion).sql"
    $builtInstallSql = Join-Path $sqlBuildDir $installSqlName
    if (-not (Test-Path -LiteralPath $builtInstallSql -PathType Leaf)) {
        throw "Expected generated install SQL was not produced: $builtInstallSql"
    }

    $generatedSqlFiles = @(Get-ChildItem -LiteralPath $sqlBuildDir -File -Filter "timescaledb--*.sql" | Sort-Object Name)
    if ($generatedSqlFiles.Count -ne $script:ExpectedSqlFileCount) {
        throw "Expected $($script:ExpectedSqlFileCount) generated SQL files under '$sqlBuildDir', found $($generatedSqlFiles.Count)."
    }

    foreach ($sqlFile in $generatedSqlFiles) {
        if ($sqlFile.Length -le 0) {
            throw "Generated SQL file is empty: $($sqlFile.FullName)"
        }
    }

    Copy-Item -LiteralPath $builtLoaderDll -Destination (Join-Path $BuildOutputDir "timescaledb.dll") -Force
    Copy-Item -LiteralPath $builtVersionedDll -Destination (Join-Path $BuildOutputDir $versionedDllName) -Force
    Copy-Item -LiteralPath $builtControl -Destination (Join-Path $BuildOutputDir "timescaledb.control") -Force
    foreach ($sqlFile in $generatedSqlFiles) {
        Copy-Item -LiteralPath $sqlFile.FullName -Destination (Join-Path $BuildOutputDir $sqlFile.Name) -Force
    }

    # Final fail-closed check on BuildOutputDir: zero TSL files allowed.
    $stagedTsl = @(Get-ChildItem -LiteralPath $BuildOutputDir -Recurse -File |
        Where-Object { $_.Name -imatch '(?:^|[-_])tsl(?:[-_.]|$)' })
    if ($stagedTsl.Count -gt 0) {
        $stagedList = ($stagedTsl | ForEach-Object { $_.Name }) -join ", "
        throw "TSL files must never be staged in BuildOutputDir: $stagedList"
    }

    Write-Host "Built pinned timescaledb $($script:PinnedUpstreamVersion) (Apache-2.0 only, SQL $($script:PinnedSqlVersion), $($generatedSqlFiles.Count) SQL files, 2 DLLs, 0 TSL artifacts) for PostgreSQL $PostgreSqlMajor."
}
finally {
    if (Test-Path -LiteralPath $cmakeBuildDir) {
        try { Remove-Item -LiteralPath $cmakeBuildDir -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary CMake build directory '$cmakeBuildDir': $_" }
    }
}
