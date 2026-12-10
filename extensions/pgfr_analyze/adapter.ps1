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

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major for pgfr_analyze: $PostgreSqlMajor"
}

$declarationPath = Join-Path $PSScriptRoot "extension.json"
$declaration = Get-Content -LiteralPath $declarationPath -Raw | ConvertFrom-Json
$expectedCommit = [string]$declaration.upstream.commit
$sqlVersion = [string]$declaration.packaging.sqlVersion

$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit SHA mismatch for pgfr_analyze: expected '$expectedCommit', got '$actualCommit'."
}

$pgConfigPath = Join-Path $PgRoot "bin\pg_config.exe"
$pgVersion = (& $pgConfigPath --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch "^PostgreSQL\s+$PostgreSqlMajor(?:\.|\s)") {
    throw "Unexpected PostgreSQL version from pg_config: '$pgVersion' (expected major $PostgreSqlMajor)."
}

$extSourceDir = Join-Path $UpstreamDir "pgfr_analyze"
$controlSourcePath = Join-Path $extSourceDir "extension.control"
$installSqlPath = Join-Path $extSourceDir "install.sql"

if (-not (Test-Path -LiteralPath $controlSourcePath)) {
    throw "Missing upstream control file: $controlSourcePath"
}
if (-not (Test-Path -LiteralPath $installSqlPath)) {
    throw "Missing upstream install script: $installSqlPath"
}

$controlRaw = [IO.File]::ReadAllText($controlSourcePath, [Text.UTF8Encoding]::new($false))
if ($controlRaw -notmatch "(?m)^default_version\s*=\s*'0\.0\.0'\s*$") {
    throw "Expected placeholder default_version = '0.0.0' in $controlSourcePath."
}
if ($controlRaw -notmatch "(?m)^relocatable\s*=\s*false\s*$") {
    throw "Expected relocatable = false in $controlSourcePath."
}
if ($controlRaw -notmatch "(?m)^requires\s*=\s*'pgfr_record'\s*$") {
    throw "Expected requires = 'pgfr_record' in $controlSourcePath."
}

$controlUpdated = [regex]::Replace(
    $controlRaw.Replace("`r`n", "`n"),
    "(?m)^default_version\s*=\s*'0\.0\.0'\s*$",
    "default_version = '$sqlVersion'"
)

$sb = [Text.StringBuilder]::new()
[void]$sb.AppendLine("-- Assembled for PostgreSQL CREATE EXTENSION from pgfr_analyze/install.sql (v$sqlVersion)")
$installLines = [IO.File]::ReadAllLines($installSqlPath, [Text.UTF8Encoding]::new($false))
$inlinedCount = 0
foreach ($line in $installLines) {
    if ($line -match '^\s*\\ir\s+(\S+)\s*$') {
        $relPath = $Matches[1]
        $fragmentPath = Join-Path $extSourceDir ($relPath -replace '/', [IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $fragmentPath)) {
            throw "Missing SQL fragment referenced by \ir: $fragmentPath"
        }
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("-- ==========================================================")
        [void]$sb.AppendLine("-- pgfr_analyze/$relPath")
        [void]$sb.AppendLine("-- ==========================================================")
        $fragmentText = [IO.File]::ReadAllText($fragmentPath, [Text.UTF8Encoding]::new($false)).Replace("`r`n", "`n")
        [void]$sb.AppendLine($fragmentText)
        $inlinedCount++
    }
    elseif ($line -match '^\s*\\') {
        throw "Unhandled psql metacommand in ${installSqlPath}: $line"
    }
    else {
        [void]$sb.AppendLine($line)
    }
}

if ($inlinedCount -lt 1) {
    throw "Expected at least one \ir directive in $installSqlPath."
}

$assembledSql = $sb.ToString().Replace("`r`n", "`n")
if ($assembledSql -match '(?m)^\s*\\') {
    throw "Assembled SQL for pgfr_analyze still contains a psql metacommand."
}

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$utf8NoBom = [Text.UTF8Encoding]::new($false)
$outputControlPath = Join-Path $BuildOutputDir "pgfr_analyze.control"
$outputSqlPath = Join-Path $BuildOutputDir "pgfr_analyze--$sqlVersion.sql"

[IO.File]::WriteAllText($outputControlPath, $controlUpdated, $utf8NoBom)
[IO.File]::WriteAllText($outputSqlPath, $assembledSql, $utf8NoBom)

Write-Host "Generated pgfr_analyze $sqlVersion SQL-only extension ($inlinedCount inlined SQL fragments) for PostgreSQL $PostgreSqlMajor at $BuildOutputDir"
