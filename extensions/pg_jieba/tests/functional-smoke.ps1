[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $false)]
    [int]$Port = 55432,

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
$output = & $psql -h 127.0.0.1 -p $Port -d $Database -v ON_ERROR_STOP=1 -At -f $smokeSql
if ($LASTEXITCODE -ne 0) {
    throw "pg_jieba smoke.sql failed with exit code $LASTEXITCODE"
}

$requiredTokens = @(
    "extversion=1.1.0",
    "lextype_nonzero=true",
    "to_tsvector_jiebaqry_match=true",
    "jiebacfg_mapping=true",
    "jiebaqry_mapping=true",
    "user_dict_cloud=true",
    "user_dict_blockchain=true",
    "stopwords_filtered=true",
    "dropped_clean=true"
)

$joined = ($output -join "`n")
foreach ($token in $requiredTokens) {
    if ($joined -notmatch [regex]::Escape($token)) {
        throw "pg_jieba functional guarantee assertion missing: $token"
    }
}

Write-Host "[pg_jieba] All $($requiredTokens.Count) functional guarantee assertions passed."
