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
    throw "Unsupported PostgreSQL major for pgtap: $PostgreSqlMajor"
}

$declarationPath = Join-Path $PSScriptRoot "extension.json"
$declaration = Get-Content -LiteralPath $declarationPath -Raw | ConvertFrom-Json
$expectedCommit = [string]$declaration.upstream.commit

$actualCommit = (& git -C $UpstreamDir rev-parse HEAD).Trim().ToLowerInvariant()
if ($LASTEXITCODE -ne 0 -or $actualCommit -cne $expectedCommit) {
    throw "Upstream commit SHA mismatch for pgtap: expected '$expectedCommit', got '$actualCommit'."
}

$pgConfigPath = Join-Path $PgRoot "bin\pg_config.exe"
$pgVersion = (& $pgConfigPath --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch "^PostgreSQL\s+$PostgreSqlMajor(?:\.|\s)") {
    throw "Unexpected PostgreSQL version from pg_config: '$pgVersion' (expected major $PostgreSqlMajor)."
}

$controlPath = Join-Path $UpstreamDir "pgtap.control"
$control = Get-Content -LiteralPath $controlPath -Raw
if ($control -notmatch "(?m)^default_version\s*=\s*'1\.3\.4'\s*$") {
    throw "Expected default_version = '1.3.4' in pgtap.control."
}

$templatePath = Join-Path $UpstreamDir "sql\pgtap.sql.in"
$sql = Get-Content -LiteralPath $templatePath -Raw
if (-not $sql.Contains("__OS__") -or -not $sql.Contains("__VERSION__")) {
    throw "pgTAP SQL template is missing expected __OS__ or __VERSION__ placeholders: $templatePath"
}

$generatedSql = $sql.Replace("__OS__", "MSWin32").Replace("__VERSION__", "1.3")

[void][IO.Directory]::CreateDirectory($BuildOutputDir)
$outputSqlPath = Join-Path $BuildOutputDir "pgtap--1.3.4.sql"
[IO.File]::WriteAllText($outputSqlPath, $generatedSql, [Text.UTF8Encoding]::new($false))

if (-not (Test-Path -LiteralPath $outputSqlPath)) {
    throw "Expected pgtap--1.3.4.sql was not produced: $outputSqlPath"
}

Write-Host "Generated pgTAP 1.3.4 SQL-only package source for PostgreSQL $PostgreSqlMajor at $outputSqlPath"
