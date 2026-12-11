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
$ErrorActionPreference = 'Stop'

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'extension.json') -Raw | ConvertFrom-Json
$expectedCommit = [string]$config.upstream.commit
if ($expectedCommit -cnotmatch '^[a-f0-9]{40}$' -or $config.upstream.repository -cne 'CrunchyData/pgbouncer_fdw') {
    throw 'Invalid upstream identity for pgbouncer_fdw'
}

$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit mismatch for pgbouncer_fdw: expected '$expectedCommit', got '$actualCommit'"
}

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for pgbouncer_fdw: $PostgreSqlMajor"
}

$pgConfig = Join-Path $PgRoot 'bin\pg_config.exe'
$pgVersion = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch '^PostgreSQL\s+(15|16|17|18|19)(?:\.|\s)') {
    throw "Unsupported PostgreSQL version: $pgVersion"
}
$pgMajor = [int]$Matches[1]
if ($pgMajor -ne $PostgreSqlMajor) {
    throw "PostgreSQL major mismatch: pg_config reports $pgMajor, expected $PostgreSqlMajor"
}

$expectedVersion = [string]$config.upstream.version
$expectedRef = 'v' + $expectedVersion
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedRef) {
    throw 'Invalid or mismatched pinned pgbouncer_fdw version/ref'
}

$controlPath = Join-Path $UpstreamDir 'pgbouncer_fdw.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    throw 'Missing pgbouncer_fdw.control in upstream source'
}
$control = Get-Content -LiteralPath $controlPath -Raw
$escapedVersion = [regex]::Escape($expectedVersion)
if ($control -cnotmatch "(?m)^default_version\s*=\s*'$escapedVersion'\s*$") {
    throw "Upstream control default_version disagrees with pinned version ($expectedVersion)"
}
if ($control -cnotmatch "(?m)^requires\s*=\s*'?dblink'?\s*$") {
    throw 'Expected requires = dblink in upstream pgbouncer_fdw.control'
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)

# Concatenate upstream SQL components in canonical Makefile order:
# $(sort $(wildcard sql/tables/*.sql)) $(sort $(wildcard sql/functions/*.sql)) $(sort $(wildcard sql/views/*.sql))
$chunks = [System.Collections.Generic.List[string]]::new()
$sqlFileCount = 0
foreach ($group in @('sql/tables', 'sql/functions', 'sql/views')) {
    $groupDir = Join-Path $UpstreamDir $group
    if (-not (Test-Path -LiteralPath $groupDir -PathType Container)) {
        throw "Missing SQL directory: $group"
    }
    $files = @(Get-ChildItem -LiteralPath $groupDir -File -Filter '*.sql' | Sort-Object Name)
    if ($files.Count -eq 0) {
        throw "Missing SQL components in $group"
    }
    foreach ($file in $files) {
        $text = [IO.File]::ReadAllText($file.FullName, [Text.Encoding]::UTF8)
        $text = ($text -replace "`r`n", "`n").TrimEnd("`n")
        $chunks.Add($text)
        $sqlFileCount++
    }
}

$sqlOutputPath = Join-Path $BuildOutputDir "pgbouncer_fdw--$expectedVersion.sql"
[IO.File]::WriteAllText(
    $sqlOutputPath,
    ($chunks -join "`n") + "`n",
    [Text.UTF8Encoding]::new($false)
)

$outputSize = (Get-Item -LiteralPath $sqlOutputPath).Length
if ($outputSize -lt 50000) {
    throw "Generated SQL unexpectedly small ($outputSize bytes): $sqlOutputPath"
}

Write-Host "Generated pgbouncer_fdw--$expectedVersion.sql ($sqlFileCount components, $outputSize bytes) for PostgreSQL $PostgreSqlMajor in $BuildOutputDir"
