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

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw 'Only PG15-18 are allowed for timescaledb'
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedVersion = [string]$config.upstream.version
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedVersion) -or [string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Untrusted timescaledb version metadata for functional test'
}

$libDir = Join-Path $PgRoot 'lib'
$loaderDll = Join-Path $libDir 'timescaledb.dll'
$versionedDll = Join-Path $libDir ("timescaledb-$expectedVersion.dll")
if (-not (Test-Path -LiteralPath $loaderDll -PathType Leaf)) {
    throw "Missing loader DLL in PgRoot/lib: $loaderDll"
}
if (-not (Test-Path -LiteralPath $versionedDll -PathType Leaf)) {
    throw "Missing versioned DLL in PgRoot/lib: $versionedDll"
}
$tslFiles = @(Get-ChildItem -LiteralPath $libDir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -imatch 'timescaledb.*tsl' })
if ($tslFiles.Count -gt 0) {
    $names = ($tslFiles | ForEach-Object { $_.Name }) -join ', '
    throw "Unexpected TSL binaries present in PgRoot/lib: $names"
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

function Wait-PgReady {
    param([string]$BinDir, [int]$Port)
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $BinDir 'pg_isready.exe') -h 127.0.0.1 -p $Port -q
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    throw 'Temporary PostgreSQL never became ready'
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('timescaledb-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$verifySqlFile = Join-Path $root 'verify.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    Add-Content -Path (Join-Path $data 'postgresql.conf') -Value @(
        "shared_preload_libraries = 'timescaledb'",
        "timescaledb.telemetry_level = 'off'"
    ) -Encoding ascii

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'Preload startup failed' }
    $started = $true
    Wait-PgReady -BinDir $bin -Port $PgPort

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION timescaledb;

DO $ts$
DECLARE
    ext_ver text;
    ts_license text;
    ts_telemetry text;
    ts_bgw text;
    bucket_cnt integer;
    chunk_cnt_before integer;
    chunk_cnt_after integer;
    tsl_rejected boolean := false;
BEGIN
    SELECT extversion
      INTO ext_ver
      FROM pg_extension
     WHERE extname = 'timescaledb';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong timescaledb extension version: %', ext_ver;
    END IF;

    ts_license := current_setting('timescaledb.license');
    IF ts_license IS DISTINCT FROM 'apache' THEN
        RAISE EXCEPTION 'Expected timescaledb.license=apache, got: %', ts_license;
    END IF;

    ts_telemetry := current_setting('timescaledb.telemetry_level');
    IF ts_telemetry IS DISTINCT FROM 'off' THEN
        RAISE EXCEPTION 'Expected timescaledb.telemetry_level=off, got: %', ts_telemetry;
    END IF;

    ts_bgw := current_setting('timescaledb.max_background_workers');
    IF ts_bgw IS NULL OR ts_bgw = '' THEN
        RAISE EXCEPTION 'timescaledb.max_background_workers GUC not registered';
    END IF;

    CREATE TABLE smoke_metrics (
        ts timestamptz NOT NULL,
        device_id integer NOT NULL,
        val double precision NOT NULL
    );

    PERFORM create_hypertable('smoke_metrics', by_range('ts', INTERVAL '1 day'));

    INSERT INTO smoke_metrics (ts, device_id, val) VALUES
        ('2026-01-01 00:15:00+00', 1, 10.0),
        ('2026-01-01 00:45:00+00', 1, 20.0),
        ('2026-01-02 01:10:00+00', 2, 30.0),
        ('2026-01-03 02:20:00+00', 2, 40.0);

    SELECT count(*)
      INTO bucket_cnt
      FROM (
          SELECT time_bucket('1 hour', ts) AS b, avg(val)
            FROM smoke_metrics
           GROUP BY 1
      ) sub;

    IF bucket_cnt <> 3 THEN
        RAISE EXCEPTION 'Expected 3 hourly time_bucket rows, got %', bucket_cnt;
    END IF;

    SELECT count(*) INTO chunk_cnt_before FROM show_chunks('smoke_metrics');
    IF chunk_cnt_before <> 3 THEN
        RAISE EXCEPTION 'Expected 3 chunks before drop_chunks, got %', chunk_cnt_before;
    END IF;

    PERFORM drop_chunks('smoke_metrics', older_than => TIMESTAMPTZ '2026-01-02 00:00:00+00');

    SELECT count(*) INTO chunk_cnt_after FROM show_chunks('smoke_metrics');
    IF chunk_cnt_after <> 2 THEN
        RAISE EXCEPTION 'Expected 2 chunks after drop_chunks, got %', chunk_cnt_after;
    END IF;

    -- Confirm TSL-only compression feature is rejected under Apache-only build.
    BEGIN
        EXECUTE 'ALTER TABLE smoke_metrics SET (timescaledb.compress)';
    EXCEPTION
        WHEN feature_not_supported THEN
            tsl_rejected := true;
    END;

    IF NOT tsl_rejected THEN
        RAISE EXCEPTION 'TSL compression feature was unexpectedly permitted in Apache-only build';
    END IF;

    DROP TABLE smoke_metrics;
END
$ts$;

DROP EXTENSION timescaledb CASCADE;

DO $check$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
        RAISE EXCEPTION 'timescaledb extension still present after DROP EXTENSION';
    END IF;
END
$check$;
'@
    $verifySql = $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion)
    Set-Content -LiteralPath $verifySqlFile -Value $verifySql -Encoding utf8

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) {
        throw 'timescaledb functional smoke SQL failed'
    }

    Write-Host "PASS: timescaledb (Apache-2.0) PG$PostgreSqlMajor functional smoke test"
}
catch {
    if (Test-Path -LiteralPath $log -PathType Leaf) {
        Write-Host '=== PostgreSQL server.log ==='
        Get-Content -LiteralPath $log -Tail 80 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($started) {
        try {
            & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null
        } catch {
            Write-Warning "Failed to stop temporary PostgreSQL instance: $_"
        }
    }
    if (Test-Path -LiteralPath $root) {
        try { Remove-Item -LiteralPath $root -Recurse -Force }
        catch { Write-Warning "Failed to clean up temporary directory '$root': $_" }
    }
}
