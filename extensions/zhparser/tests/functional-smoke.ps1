[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $false)]
    [Alias("PgPort")]
    [int]$Port = 55432,

    [Parameter(Mandatory = $false)]
    [int]$PostgreSqlMajor = 18,

    [Parameter(Mandatory = $false)]
    [string]$Database = "postgres"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$psql = Join-Path $PgRoot "bin\psql.exe"
if (-not (Test-Path -LiteralPath $psql)) {
    throw "psql.exe not found under $PgRoot"
}

$smokeSql = Join-Path $PSScriptRoot "smoke.sql"
$output = & $psql -h 127.0.0.1 -p $Port -U postgres -d $Database -v ON_ERROR_STOP=1 -At -f $smokeSql
if ($LASTEXITCODE -ne 0) {
    throw "zhparser smoke.sql failed with exit code $LASTEXITCODE"
}

$requiredTokens = @(
    "extversion=2.3",
    "tokentype_n=n:noun",
    "dict_multiword_ok=t",
    "rules_special_cpp=t",
    "fts_match=t",
    "punct_ignored=t",
    "multi_short_ok=t",
    "dropped_clean=t"
)

$joined = ($output -join "`n")
foreach ($token in $requiredTokens) {
    if ($joined -notmatch [regex]::Escape($token)) {
        throw "zhparser functional guarantee assertion missing: $token"
    }
}

Write-Host "[zhparser] All $($requiredTokens.Count) functional guarantee assertions passed."
