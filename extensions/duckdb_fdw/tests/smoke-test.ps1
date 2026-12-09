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
$ErrorActionPreference = 'Stop'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw 'Only PG15-19 are allowed'
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Untrusted duckdb_fdw SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('duckdb_fdw-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$duckdbFile = (Join-Path $root 'smoke.duckdb').Replace('\', '/')
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" start
    if ($LASTEXITCODE -ne 0) { throw 'pg_ctl start failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    $sqlBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
CREATE EXTENSION duckdb_fdw;
DO $$
DECLARE
    ext_ver text;
    duck_ver text;
    runtime_status text;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'duckdb_fdw';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong duckdb_fdw extension version: %', ext_ver;
    END IF;

    duck_ver := duckdb_fdw_version();
    IF duck_ver IS NULL OR duck_ver NOT LIKE 'v2.0.1%' THEN
        RAISE EXCEPTION 'Unexpected DuckDB runtime version: %', duck_ver;
    END IF;

    runtime_status := duckdb_fdw_runtime_compatibility_status();
    IF runtime_status IS DISTINCT FROM 'no_peer_loaded' THEN
        RAISE EXCEPTION 'Unexpected runtime compatibility status: %', runtime_status;
    END IF;
END $$;

CREATE SERVER duckdb_smoke_svr
    FOREIGN DATA WRAPPER duckdb_fdw
    OPTIONS (database '@@DUCKDB_FILE@@');

SELECT duckdb_execute(
    'duckdb_smoke_svr',
    'CREATE TABLE items (id INTEGER, label VARCHAR); INSERT INTO items VALUES (1, ''alpha''), (2, ''beta'');'
);

CREATE FOREIGN TABLE duckdb_smoke_items (
    id integer,
    label text
) SERVER duckdb_smoke_svr OPTIONS (table 'items');

DO $$
DECLARE
    row_count bigint;
    labels text;
BEGIN
    SELECT count(*), string_agg(label, ',' ORDER BY id)
    INTO row_count, labels
    FROM duckdb_smoke_items;

    IF row_count <> 2 OR labels IS DISTINCT FROM 'alpha,beta' THEN
        RAISE EXCEPTION 'Unexpected DuckDB foreign table result: count=%, labels=%', row_count, labels;
    END IF;
END $$;

SELECT
    duckdb_fdw_version() AS duckdb_version,
    duckdb_fdw_runtime_compatibility_status() AS runtime_status,
    (SELECT count(*) FROM duckdb_smoke_items) AS row_count;

DROP FOREIGN TABLE duckdb_smoke_items;
DROP SERVER duckdb_smoke_svr;
DROP EXTENSION duckdb_fdw;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion).Replace('@@DUCKDB_FILE@@', $duckdbFile) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'duckdb_fdw SQL smoke failed' }
    Write-Host "PASS: duckdb_fdw PG$PostgreSqlMajor functional smoke test"
}
catch {
    if (Test-Path $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($started -or (Test-Path (Join-Path $data 'postmaster.pid'))) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path $root) {
        try { Remove-Item $root -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
