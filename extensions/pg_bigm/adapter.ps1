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

$cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
if ($null -ne $cmakeCmd) {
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
} else {
    Write-Host "[diag] cmake: not-found"
}

$vsVersion = Resolve-VswhereProperty -Property "installationVersion"

$sourceDir = Join-Path $PSScriptRoot "packaging"
$releaseDir = Join-Path $BuildOutputDir "Release"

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
    cmake -S $sourceDir -B $BuildOutputDir -G $generator -A x64 "-DPGROOT=$PgRoot" "-DUPSTREAM_DIR=$UpstreamDir"
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using generator '$generator'."
    }

    cmake --build $BuildOutputDir --config Release
    if ($LASTEXITCODE -ne 0) {
        throw "CMake build failed for PostgreSQL $PostgreSqlMajor."
    }
} else {
    [void](Initialize-MsvcEnvironment -RequiredTools @("cl.exe"))

    $ninjaCmd = Get-Command ninja -ErrorAction SilentlyContinue
    $fallbackGenerator = if ($null -ne $ninjaCmd) { "Ninja" } else { "NMake Makefiles" }
    Write-Host "[diag] Using fallback CMake generator: '$fallbackGenerator'"

    cmake -S $sourceDir -B $BuildOutputDir -G $fallbackGenerator `
        "-DCMAKE_BUILD_TYPE=Release" `
        "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY=$releaseDir" `
        "-DCMAKE_LIBRARY_OUTPUT_DIRECTORY=$releaseDir" `
        "-DPGROOT=$PgRoot" `
        "-DUPSTREAM_DIR=$UpstreamDir"
    if ($LASTEXITCODE -ne 0) {
        throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
    }

    cmake --build $BuildOutputDir --config Release
    if ($LASTEXITCODE -ne 0) {
        throw "CMake build failed for PostgreSQL $PostgreSqlMajor using fallback generator '$fallbackGenerator'."
    }

    $fallbackDll = Join-Path $releaseDir "pg_bigm.dll"
    if (-not (Test-Path -LiteralPath $fallbackDll)) {
        $rootDll = Join-Path $BuildOutputDir "pg_bigm.dll"
        if (Test-Path -LiteralPath $rootDll) {
            [void][IO.Directory]::CreateDirectory($releaseDir)
            Copy-Item -LiteralPath $rootDll -Destination $fallbackDll -Force
        }
    }
}

$dll = Join-Path $BuildOutputDir "Release\pg_bigm.dll"
if (-not (Test-Path -LiteralPath $dll)) {
    throw "Expected pg_bigm.dll was not produced: $dll"
}
