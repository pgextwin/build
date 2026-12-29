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
$output = & $psql -h 127.0.0.1 -p $Port -U postgres -d $Database -v ON_ERROR_STOP=1 -At -f $smokeSql
if ($LASTEXITCODE -ne 0) {
    throw "pg_tokenizer smoke.sql failed with exit code $LASTEXITCODE"
}

$requiredTokens = @(
    "extversion=0.1.1",
    "preload_confirmed=true",
    "bert_nonempty=true",
    "llmlingua2_nonempty=true",
    "custom_model_roundtrip=true",
    "removed_gemma2b=true",
    "removed_wiki_tocken=true",
    "hf_model_tokens={0,1,2}",
    "dropped_clean=true"
)

$joined = ($output -join "`n")
foreach ($token in $requiredTokens) {
    if ($joined -notmatch [regex]::Escape($token)) {
        throw "pg_tokenizer functional guarantee assertion missing: $token"
    }
}

Write-Host "[pg_tokenizer] All $($requiredTokens.Count) functional guarantee assertions passed."
