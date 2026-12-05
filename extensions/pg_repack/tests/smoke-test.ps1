#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [int]$PgPort,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for central pg_repack smoke test: $PostgreSqlMajor (expected 15-19)."
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\extension.json") -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw "Missing packaging.sqlVersion in extension.json."
}

$bin = Join-Path $PgRoot "bin"
$pgConfig = Join-Path $bin "pg_config.exe"
$pgVersionText = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersionText -notmatch ("^PostgreSQL\s+" + $PostgreSqlMajor + "[.\s]")) {
    throw "Wrong PostgreSQL distribution: $pgVersionText"
}

$initdb = Join-Path $bin "initdb.exe"
$pgCtl = Join-Path $bin "pg_ctl.exe"
$pgIsReady = Join-Path $bin "pg_isready.exe"
$psql = Join-Path $bin "psql.exe"
$repack = Join-Path $bin "pg_repack.exe"

if (-not (Test-Path -LiteralPath $repack -PathType Leaf)) {
    throw "Installed client executable was not found: $repack"
}

$tempRoot = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$workRoot = Join-Path $tempRoot ("pg_repack-pg$PostgreSqlMajor-smoke-" + [Guid]::NewGuid().ToString("N"))
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "server.log"
$setupSql = Join-Path $workRoot "setup.sql"
[void][IO.Directory]::CreateDirectory($workRoot)

function Show-PostgresLog {
    if (Test-Path -LiteralPath $logFile) {
        Write-Host "----- PostgreSQL log -----"
        Get-Content -LiteralPath $logFile -Tail 300
        Write-Host "--------------------------"
    }
}

function Wait-Postgres {
    for ($i = 0; $i -lt 45; $i++) {
        & $pgIsReady -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) {
            return
        }
        Start-Sleep -Seconds 2
    }
    Show-PostgresLog
    throw "Temporary PostgreSQL cluster did not become ready."
}

$passed = $false
try {
    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    & $pgCtl -D $dataDir -l $logFile -o "-p $PgPort -c listen_addresses=127.0.0.1" start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL."
    }

    Wait-Postgres

    @'
CREATE EXTENSION pg_repack;
DROP TABLE IF EXISTS public.pgextwin_repack_probe;
CREATE TABLE public.pgextwin_repack_probe (
    id integer PRIMARY KEY,
    payload text NOT NULL
);
INSERT INTO public.pgextwin_repack_probe
SELECT g, repeat(md5(g::text), 4)
FROM generate_series(1, 20000) AS g;
UPDATE public.pgextwin_repack_probe
SET payload = payload || '-updated'
WHERE id % 3 = 0;
DELETE FROM public.pgextwin_repack_probe
WHERE id % 7 = 0;
ANALYZE public.pgextwin_repack_probe;
'@ | Set-Content -LiteralPath $setupSql -Encoding utf8

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $setupSql
    if ($LASTEXITCODE -ne 0) {
        throw "pg_repack setup SQL failed."
    }

    $beforeCount = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT count(*) FROM public.pgextwin_repack_probe;") | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query pre-repack row count."
    }
    $beforeNode = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT pg_relation_filenode('public.pgextwin_repack_probe'::regclass);") | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query pre-repack relation filenode."
    }

    & $repack -h 127.0.0.1 -p $PgPort -U postgres -d postgres --table public.pgextwin_repack_probe --no-order
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_repack.exe failed to repack the probe table."
    }

    $afterCount = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT count(*) FROM public.pgextwin_repack_probe;") | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query post-repack row count."
    }
    $afterNode = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT pg_relation_filenode('public.pgextwin_repack_probe'::regclass);") | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query post-repack relation filenode."
    }
    $version = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT repack.version();") | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to query repack.version()."
    }

    if (([string]$beforeCount).Trim() -ne ([string]$afterCount).Trim()) {
        throw "Row count changed during pg_repack: before=$beforeCount after=$afterCount"
    }

    if (([string]$beforeNode).Trim() -eq ([string]$afterNode).Trim()) {
        throw "Relation filenode did not change; the probe table was not physically repacked."
    }

    $expectedVersionText = "pg_repack $expectedSqlVersion"
    if (([string]$version).Trim() -cne $expectedVersionText) {
        throw "Unexpected extension version output: '$version' (expected '$expectedVersionText')"
    }

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP TABLE public.pgextwin_repack_probe; DROP EXTENSION pg_repack;"
    if ($LASTEXITCODE -ne 0) {
        throw "pg_repack smoke-test cleanup failed."
    }

    $passed = $true
}
catch {
    Show-PostgresLog
    throw
}
finally {
    try {
        if (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid")) {
            & $pgCtl -D $dataDir -m fast stop
        }
    }
    finally {
        if ($passed -and (Test-Path -LiteralPath $workRoot)) {
            Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "PASS: pg_repack PG$PostgreSqlMajor functional smoke test"
