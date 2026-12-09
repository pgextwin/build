#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the h3 PostgreSQL extension DLL and generated SQL/control files for one PostgreSQL major.

.DESCRIPTION
    Builds zachasme/h3-pg pinned at commit 04227cb62a7338eb2a655fff875b125de2f043f4
    (CMake project VERSION 4.2.3; INSTALL_VERSION "unreleased") using CMake + MSVC.
    Only the h3 extension target (postgresql_h3) is built and staged; h3_postgis is
    excluded because it depends on PostGIS.

    The Uber H3 core library (v4.2.0) is fetched and SHA-256 verified by upstream's
    cmake/h3/CMakeLists.txt via FetchContent and statically linked into h3.dll.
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

$script:PinnedName = "h3"
$script:PinnedUpstreamRepository = "zachasme/h3-pg"
$script:PinnedUpstreamRef = "04227cb62a7338eb2a655fff875b125de2f043f4"
$script:PinnedUpstreamVersion = "4.2.3"
$script:PinnedUpstreamCommit = "04227cb62a7338eb2a655fff875b125de2f043f4"
$script:PinnedSqlVersion = "unreleased"

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for central h3 build: $PostgreSqlMajor (expected 15-19)."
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
    throw "extension.json identity does not match the audited h3 4.2.3 pin ($script:PinnedUpstreamCommit)."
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
$cmakeBuildDir = Join-Path $tempBase ("h3-cmake-pg" + $PostgreSqlMajor + "-" + [Guid]::NewGuid().ToString("N"))
New-Item -Path $cmakeBuildDir -ItemType Directory -Force | Out-Null
New-Item -Path $BuildOutputDir -ItemType Directory -Force | Out-Null

$pgConfigForward = $pgConfig -replace '\\', '/'
$commonArgs = @(
    "-S", $UpstreamDir,
    "-B", $cmakeBuildDir,
    "-DBUILD_TESTING=OFF",
    "-DPOSTGRESQL_VERSION=$PostgreSqlMajor",
    "-DPostgreSQL_CONFIG=$pgConfigForward"
)
if ($PostgreSqlMajor -ge 19) {
    $commonArgs += @(
        "-DCMAKE_C_STANDARD=17",
        "-DCMAKE_C_STANDARD_REQUIRED=ON"
    )
}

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
        Write-Host "[diag] Configuring h3 with CMake generator: '$generator' (-A x64)"
        & cmake @commonArgs -G $generator -A x64
        if ($LASTEXITCODE -ne 0) {
            throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using generator '$generator'."
        }

        & cmake --build $cmakeBuildDir --config Release --target postgresql_h3
        if ($LASTEXITCODE -ne 0) {
            throw "CMake build failed for PostgreSQL $PostgreSqlMajor (target postgresql_h3)."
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

        & cmake --build $cmakeBuildDir --config Release --target postgresql_h3
        if ($LASTEXITCODE -ne 0) {
            throw "CMake build failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
        }
    }

    $dllCandidates = @(
        (Join-Path $cmakeBuildDir "h3\Release\h3.dll"),
        (Join-Path $cmakeBuildDir "h3\h3.dll")
    )
    $builtDll = $null
    foreach ($candidate in $dllCandidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $builtDll = $candidate
            break
        }
    }
    if ($null -eq $builtDll) {
        throw "Expected h3.dll was not produced under $cmakeBuildDir\h3."
    }

    $builtControl = Join-Path $cmakeBuildDir "h3\h3.control"
    if (-not (Test-Path -LiteralPath $builtControl -PathType Leaf)) {
        throw "Expected h3.control was not produced: $builtControl"
    }
    $controlText = Get-Content -LiteralPath $builtControl -Raw -Encoding utf8
    $versionMatches = [regex]::Matches($controlText, "(?m)^\s*default_version\s*=\s*'([^']+)'")
    if ($versionMatches.Count -ne 1 -or $versionMatches[0].Groups[1].Value -cne $script:PinnedSqlVersion) {
        throw "Generated h3.control default_version does not match expected sqlVersion '$script:PinnedSqlVersion'."
    }

    $builtSql = Join-Path $cmakeBuildDir ("h3\h3--" + $script:PinnedSqlVersion + ".sql")
    if (-not (Test-Path -LiteralPath $builtSql -PathType Leaf)) {
        throw "Expected generated install SQL was not produced: $builtSql"
    }
    if ((Get-Item -LiteralPath $builtSql).Length -le 0) {
        throw "Generated install SQL is empty: $builtSql"
    }

    Copy-Item -LiteralPath $builtDll -Destination (Join-Path $BuildOutputDir "h3.dll") -Force
    Copy-Item -LiteralPath $builtControl -Destination (Join-Path $BuildOutputDir "h3.control") -Force
    Copy-Item -LiteralPath $builtSql -Destination (Join-Path $BuildOutputDir ("h3--" + $script:PinnedSqlVersion + ".sql")) -Force
}
finally {
    if (Test-Path -LiteralPath $cmakeBuildDir) {
        try { Remove-Item -LiteralPath $cmakeBuildDir -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary CMake build directory '$cmakeBuildDir': $_" }
    }
}
