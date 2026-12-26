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
    throw 'Untrusted pg_incremental SQL version for functional test'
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
$root = Join-Path $temp ('pg_incremental-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$verifySqlFile = Join-Path $root 'verify.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL startup failed' }
    $started = $true
    Wait-PgReady -BinDir $bin -Port $PgPort

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION pg_incremental;

DO $chk_ver$
DECLARE
    ext_ver text;
    ext_schema text;
    guc_val text;
BEGIN
    SELECT e.extversion, n.nspname
      INTO ext_ver, ext_schema
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pg_incremental';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pg_incremental extension version: %', ext_ver;
    END IF;
    IF ext_schema IS DISTINCT FROM 'pg_catalog' THEN
        RAISE EXCEPTION 'Wrong pg_incremental extension schema: %', ext_schema;
    END IF;

    -- Trigger library load and check custom GUC registered in _PG_init
    PERFORM 1 FROM incremental.pipelines;
END $chk_ver$;

-- 1. Sequence pipeline test
CREATE SCHEMA smoke_seq;
SET search_path TO smoke_seq, public;

CREATE TABLE events (
    event_id bigint GENERATED ALWAYS AS IDENTITY,
    event_time timestamptz DEFAULT now(),
    val int
);

INSERT INTO events (val) SELECT g FROM generate_series(1, 50) g;

CREATE TABLE events_agg (
    bucket int PRIMARY KEY,
    total bigint NOT NULL
);

SELECT incremental.create_sequence_pipeline(
    'seq-agg',
    source_table_name := 'events',
    schedule := NULL,
    command := $$
        INSERT INTO events_agg (bucket, total)
        SELECT 1, count(*)
        FROM events
        WHERE event_id BETWEEN $1 AND $2
        ON CONFLICT (bucket) DO UPDATE SET total = events_agg.total + EXCLUDED.total;
    $$
);

-- _PG_init has now definitely run; verify GUC
DO $chk_guc$
DECLARE
    guc_val text;
    agg_total bigint;
BEGIN
    guc_val := current_setting('incremental.default_file_list_function');
    IF guc_val IS DISTINCT FROM 'lake_file.list' THEN
        RAISE EXCEPTION 'Unexpected incremental.default_file_list_function: %', guc_val;
    END IF;

    SELECT total INTO agg_total FROM events_agg WHERE bucket = 1;
    IF agg_total IS DISTINCT FROM 50 THEN
        RAISE EXCEPTION 'Expected initial sequence pipeline total 50, got %', agg_total;
    END IF;
END $chk_guc$;

INSERT INTO events (val) SELECT g FROM generate_series(51, 80) g;
CALL incremental.execute_pipeline('seq-agg');

DO $chk_seq2$
DECLARE
    agg_total bigint;
BEGIN
    SELECT total INTO agg_total FROM events_agg WHERE bucket = 1;
    IF agg_total IS DISTINCT FROM 80 THEN
        RAISE EXCEPTION 'Expected incremental sequence pipeline total 80, got %', agg_total;
    END IF;
END $chk_seq2$;

TRUNCATE events_agg;
SELECT incremental.reset_pipeline('seq-agg', execute_immediately := true);

DO $chk_seq_reset$
DECLARE
    agg_total bigint;
BEGIN
    SELECT total INTO agg_total FROM events_agg WHERE bucket = 1;
    IF agg_total IS DISTINCT FROM 80 THEN
        RAISE EXCEPTION 'Expected reset sequence pipeline total 80, got %', agg_total;
    END IF;
END $chk_seq_reset$;

SELECT incremental.drop_pipeline('seq-agg');
DROP SCHEMA smoke_seq CASCADE;

-- 2. Time interval pipeline test
CREATE SCHEMA smoke_time;
SET search_path TO smoke_time, public;

CREATE TABLE ts_events (
    id bigint GENERATED ALWAYS AS IDENTITY,
    event_time timestamptz NOT NULL
);

INSERT INTO ts_events (event_time)
SELECT now() - interval '3 days' FROM generate_series(1, 20);

CREATE TABLE ts_agg (
    day timestamptz PRIMARY KEY,
    cnt bigint NOT NULL
);

SELECT incremental.create_time_interval_pipeline(
    'time-agg',
    '1 day',
    schedule := NULL,
    command := $$
        INSERT INTO ts_agg (day, cnt)
        SELECT date_trunc('day', event_time), count(*)
        FROM ts_events
        WHERE event_time >= $1 AND event_time < $2
        GROUP BY 1
    $$
);

DO $chk_time$
DECLARE
    total_cnt bigint;
BEGIN
    SELECT sum(cnt) INTO total_cnt FROM ts_agg;
    IF total_cnt IS DISTINCT FROM 20 THEN
        RAISE EXCEPTION 'Expected time interval pipeline total 20, got %', total_cnt;
    END IF;
END $chk_time$;

SELECT incremental.drop_pipeline('time-agg');
DROP SCHEMA smoke_time CASCADE;

-- 3. File list pipeline test (including skip_file, alter_file_list_pipeline, parallel job execution)
CREATE SCHEMA smoke_files;
SET search_path TO smoke_files, public;

CREATE TABLE file_registry (path text PRIMARY KEY);
INSERT INTO file_registry VALUES ('/data/a.csv'), ('/data/b.csv'), ('/data/skip.csv');

CREATE FUNCTION list_files(pattern text) RETURNS SETOF text
LANGUAGE sql AS $$
    SELECT path FROM smoke_files.file_registry WHERE path LIKE pattern ORDER BY path
$$;

CREATE TABLE processed_log (path text PRIMARY KEY);

SELECT incremental.create_file_list_pipeline(
    'file-pipe',
    '/data/%.csv',
    $$ INSERT INTO smoke_files.processed_log VALUES ($1) $$,
    list_function := 'smoke_files.list_files',
    schedule := NULL,
    execute_immediately := false
);

SELECT incremental.skip_file('file-pipe', '/data/skip.csv');
CALL incremental.execute_pipeline('file-pipe');

DO $chk_files1$
DECLARE
    cnt bigint;
BEGIN
    SELECT count(*) INTO cnt FROM processed_log;
    IF cnt IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'Expected 2 processed files after skip, got %', cnt;
    END IF;
END $chk_files1$;

SELECT incremental.alter_file_list_pipeline('file-pipe', 2);
INSERT INTO file_registry VALUES ('/data/c.csv'), ('/data/d.csv'), ('/data/e.csv');
CALL incremental.execute_pipeline('file-pipe', 0);
CALL incremental.execute_pipeline('file-pipe', 1);

DO $chk_files2$
DECLARE
    cnt bigint;
BEGIN
    SELECT count(*) INTO cnt FROM processed_log;
    IF cnt IS DISTINCT FROM 5 THEN
        RAISE EXCEPTION 'Expected 5 processed files after parallel jobs, got %', cnt;
    END IF;
END $chk_files2$;

SELECT incremental.drop_pipeline('file-pipe');
DROP SCHEMA smoke_files CASCADE;

SET search_path TO public;
DROP EXTENSION pg_incremental;

-- Verify incremental schema was cleaned up by drop extension trigger
DO $chk_drop$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'incremental') THEN
        RAISE EXCEPTION 'incremental schema survived DROP EXTENSION pg_incremental';
    END IF;
END $chk_drop$;

-- 4. Upgrade path test (1.4 -> 1.5 -> 1.6)
CREATE EXTENSION pg_incremental VERSION '1.4';
ALTER EXTENSION pg_incremental UPDATE TO '1.5';
ALTER EXTENSION pg_incremental UPDATE TO '@@EXPECTED_SQL_VERSION@@';

DO $chk_upg$
DECLARE
    ext_ver text;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'pg_incremental';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Upgrade to @@EXPECTED_SQL_VERSION@@ failed, got %', ext_ver;
    END IF;
END $chk_upg$;

DROP EXTENSION pg_incremental;
'@
    $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $verifySqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) { throw 'pg_incremental functional verification SQL failed' }

    Write-Host "PASS: pg_incremental PG$PostgreSqlMajor functional smoke test"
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
