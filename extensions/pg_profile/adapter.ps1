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

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for pg_profile: $PostgreSqlMajor"
}

$declarationPath = Join-Path $PSScriptRoot "extension.json"
$declaration = Get-Content -LiteralPath $declarationPath -Raw | ConvertFrom-Json
$expectedCommit = [string]$declaration.upstream.commit

$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit SHA mismatch for pg_profile: expected '$expectedCommit', got '$actualCommit'."
}

# GNU sed reads upstream scripts and assets with their original LF line endings.
& git -C $UpstreamDir -c core.autocrlf=false checkout-index --force --all
if ($LASTEXITCODE -ne 0) {
    throw "Could not restore upstream Makefile inputs for pg_profile."
}

$bash = "C:\msys64\usr\bin\bash.exe"
if (-not (Test-Path -LiteralPath $bash)) {
    throw "MSYS2 bash was not found at '$bash'."
}

$generate = @'
set -euo pipefail
export PATH="/usr/bin:$PATH"
if ! command -v make >/dev/null; then
    pacman --sync --refresh --needed --noconfirm --noprogressbar make
fi

# The migration rule appends to its output, so recreate it on every build.
rm -f pg_profile--4.15--4.16.sql
# These generation targets need no PostgreSQL build rules or compiler.
make USE_PGXS=1 PGXS=/dev/null PG_CONFIG=true pg_profile.control pg_profile--4.16.sql pg_profile--4.15--4.16.sql
'@
$generate = $generate -replace "`r`n", "`n"

Push-Location -LiteralPath $UpstreamDir
try {
    & $bash --noprofile --norc -c $generate
    if ($LASTEXITCODE -ne 0) {
        throw "Upstream pg_profile Makefile generation failed."
    }
}
finally {
    Pop-Location
}

# Recipe shells can change the escaping of the upstream psql guards.
# PostgreSQL skips the guard during CREATE EXTENSION or ALTER EXTENSION UPDATE.
$guards = @{
    "pg_profile--4.16.sql" = '\echo Use "CREATE EXTENSION pg_profile" to load this file. \quit'
    "pg_profile--4.15--4.16.sql" = '\echo Use "ALTER EXTENSION pg_profile UPDATE" to load this file. \quit'
}
$utf8NoBom = [Text.UTF8Encoding]::new($false)
foreach ($file in $guards.Keys) {
    $path = Join-Path $UpstreamDir $file
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Expected generated SQL file was not produced: $path"
    }
    $sql = [IO.File]::ReadAllText($path)
    $lineEnd = $sql.IndexOf("`n")
    if ($lineEnd -lt 0) {
        throw "Generated SQL file does not contain a newline: $path"
    }
    [IO.File]::WriteAllText($path, $guards[$file] + $sql.Substring($lineEnd), $utf8NoBom)
}

$controlPath = Join-Path $UpstreamDir "pg_profile.control"
if (-not (Test-Path -LiteralPath $controlPath)) {
    throw "Expected generated control file was not produced: $controlPath"
}
$control = Get-Content -LiteralPath $controlPath -Raw
if ($control -notmatch "(?m)^default_version\s*=\s*'4\.16'\s*$") {
    throw "Expected default_version = '4.16' in generated pg_profile.control."
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$stagedFiles = @(
    "pg_profile.control",
    "pg_profile--4.16.sql",
    "pg_profile--4.15--4.16.sql"
)
foreach ($file in $stagedFiles) {
    $sourcePath = Join-Path $UpstreamDir $file
    $destPath = Join-Path $BuildOutputDir $file
    Copy-Item -LiteralPath $sourcePath -Destination $destPath -Force
    if (-not (Test-Path -LiteralPath $destPath)) {
        throw "Expected staged output file was not created: $destPath"
    }
}

Write-Host "Generated and staged pg_profile 4.16 control, install SQL, and migration SQL for PostgreSQL $PostgreSqlMajor in $BuildOutputDir (PgRoot: $PgRoot)"
