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

$sourceDir = Join-Path $PSScriptRoot "packaging"

cmake -S $sourceDir -B $BuildOutputDir -A x64 "-DPGROOT=$PgRoot" "-DUPSTREAM_DIR=$UpstreamDir"
if ($LASTEXITCODE -ne 0) {
    throw "CMake configure failed for PostgreSQL $PostgreSqlMajor."
}

cmake --build $BuildOutputDir --config Release
if ($LASTEXITCODE -ne 0) {
    throw "CMake build failed for PostgreSQL $PostgreSqlMajor."
}

$dll = Join-Path $BuildOutputDir "Release\pg_bigm.dll"
if (-not (Test-Path -LiteralPath $dll)) {
    throw "Expected pg_bigm.dll was not produced: $dll"
}
