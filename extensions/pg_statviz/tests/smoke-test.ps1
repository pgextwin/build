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
    throw "Unsupported PostgreSQL major for pg_statviz: $PostgreSqlMajor"
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../extension.json") -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw "Missing packaging.sqlVersion in extension.json"
}

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "pg_statviz-pg$PostgreSqlMajor-$runId"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$verifySql = Join-Path $workRoot "verify.sql"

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

$started = $false
try {
    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL for pg_statviz smoke test."
    }
    $started = $true

    Wait-Postgres

    $sqlBody = @'
CREATE EXTENSION pg_statviz;

DO $test$
DECLARE
    ext_ver text;
    ext_schema text;
    ext_reloc boolean;
BEGIN
    SELECT e.extversion, n.nspname, e.extrelocatable
      INTO ext_ver, ext_schema, ext_reloc
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pg_statviz';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Expected pg_statviz version @@EXPECTED_SQL_VERSION@@, got %', ext_ver;
    END IF;
    IF ext_schema IS DISTINCT FROM 'pgstatviz' THEN
        RAISE EXCEPTION 'Expected pg_statviz schema pgstatviz, got %', ext_schema;
    END IF;
    IF ext_reloc IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Expected pg_statviz relocatable=false, got %', ext_reloc;
    END IF;
END $test$;

SELECT pgstatviz.snapshot();
SELECT pg_catalog.pg_sleep(0.1);
SELECT pgstatviz.snapshot();

DO $test$
DECLARE
    snap_cnt integer;
    conn_cnt integer;
    buf_cnt integer;
    conf_cnt integer;
    db_cnt integer;
    wal_cnt integer;
    io_cnt integer;
    pg_ver_num integer;
BEGIN
    SELECT count(*) INTO snap_cnt FROM pgstatviz.snapshots;
    IF snap_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 rows in pgstatviz.snapshots, got %', snap_cnt;
    END IF;

    SELECT count(*) INTO conn_cnt
      FROM pgstatviz.conn t
      JOIN pgstatviz.snapshots s USING (snapshot_tstamp);
    IF conn_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 rows in pgstatviz.conn, got %', conn_cnt;
    END IF;

    SELECT count(*) INTO buf_cnt
      FROM pgstatviz.buf t
      JOIN pgstatviz.snapshots s USING (snapshot_tstamp);
    IF buf_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 rows in pgstatviz.buf, got %', buf_cnt;
    END IF;

    -- Upstream snapshot_conf() inserts a conf row only when the
    -- configuration changed since the previous snapshot, so two
    -- snapshots without a config change yield exactly one conf row.
    SELECT count(*) INTO conf_cnt
      FROM pgstatviz.conf t
      JOIN pgstatviz.snapshots s USING (snapshot_tstamp);
    IF conf_cnt <> 1 THEN
        RAISE EXCEPTION 'Expected 1 row in pgstatviz.conf, got %', conf_cnt;
    END IF;

    SELECT count(*) INTO db_cnt
      FROM pgstatviz.db t
      JOIN pgstatviz.snapshots s USING (snapshot_tstamp);
    IF db_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 rows in pgstatviz.db, got %', db_cnt;
    END IF;

    SELECT count(*) INTO wal_cnt
      FROM pgstatviz.wal t
      JOIN pgstatviz.snapshots s USING (snapshot_tstamp);
    IF wal_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 rows in pgstatviz.wal, got %', wal_cnt;
    END IF;

    SELECT current_setting('server_version_num')::int INTO pg_ver_num;
    IF pg_ver_num >= 160000 THEN
        SELECT count(*) INTO io_cnt
          FROM pgstatviz.io t
          JOIN pgstatviz.snapshots s USING (snapshot_tstamp);
        IF io_cnt <> 2 THEN
            RAISE EXCEPTION 'Expected 2 rows in pgstatviz.io on PG16+, got %', io_cnt;
        END IF;
    END IF;
END $test$;

SELECT pgstatviz.delete_snapshots();

DO $test$
DECLARE
    snap_cnt integer;
    conn_cnt integer;
BEGIN
    SELECT count(*) INTO snap_cnt FROM pgstatviz.snapshots;
    SELECT count(*) INTO conn_cnt FROM pgstatviz.conn;
    IF snap_cnt <> 0 OR conn_cnt <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows after delete_snapshots(), got snapshots=%, conn=%', snap_cnt, conn_cnt;
    END IF;
END $test$;

DROP EXTENSION pg_statviz;
'@
    $sqlBody.Replace("@@EXPECTED_SQL_VERSION@@", $expectedSqlVersion) |
        Set-Content -LiteralPath $verifySql -Encoding utf8NoBOM

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_statviz functional smoke test failed on PG$PostgreSqlMajor."
    }

    Write-Host "PASS: pg_statviz PG$PostgreSqlMajor functional smoke test"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        & $pgCtl -D $dataDir -m fast stop
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
