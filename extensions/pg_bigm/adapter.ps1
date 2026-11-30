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

$programFilesX86 = ${env:ProgramFiles(x86)}
if ([string]::IsNullOrWhiteSpace($programFilesX86)) {
    throw "ProgramFiles(x86) environment variable is not set; cannot locate vswhere.exe."
}

$vswhere = Join-Path $programFilesX86 "Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw "vswhere.exe was not found at '$vswhere'; cannot detect installed Visual Studio generator."
}

$vswhereArgs = @(
    "-latest",
    "-products", "*",
    "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
    "-property", "installationVersion"
)
$vsVersionRaw = (& $vswhere @vswhereArgs) | Select-Object -First 1
if ($LASTEXITCODE -ne 0) {
    throw "vswhere.exe failed with exit code $LASTEXITCODE while detecting Visual Studio."
}

$vsVersion = ([string]$vsVersionRaw).Trim()
if ([string]::IsNullOrWhiteSpace($vsVersion)) {
    $vsVersionRaw = (& $vswhere @vswhereArgs -prerelease) | Select-Object -First 1
    if ($LASTEXITCODE -ne 0) {
        throw "vswhere.exe (-prerelease) failed with exit code $LASTEXITCODE while detecting Visual Studio."
    }
    $vsVersion = ([string]$vsVersionRaw).Trim()
}

if ([string]::IsNullOrWhiteSpace($vsVersion)) {
    throw "vswhere.exe did not find an installed Visual Studio instance with VC x86/x64 tools."
}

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
$sourceDir = Join-Path $PSScriptRoot "packaging"

cmake -S $sourceDir -B $BuildOutputDir -G $generator -A x64 "-DPGROOT=$PgRoot" "-DUPSTREAM_DIR=$UpstreamDir"
if ($LASTEXITCODE -ne 0) {
    throw "CMake configure failed for PostgreSQL $PostgreSqlMajor using generator '$generator'."
}

cmake --build $BuildOutputDir --config Release
if ($LASTEXITCODE -ne 0) {
    throw "CMake build failed for PostgreSQL $PostgreSqlMajor."
}

$dll = Join-Path $BuildOutputDir "Release\pg_bigm.dll"
if (-not (Test-Path -LiteralPath $dll)) {
    throw "Expected pg_bigm.dll was not produced: $dll"
}
