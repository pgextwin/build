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

# Standalone runs must not bypass the integrated dependency hold.
throw 'DEPENDENCY_RUNTIME_HOLD: this smoke test requires a reviewed private bridge.'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major for pgfr_record: $PostgreSqlMajor"
}

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "pgfr_record-pg$PostgreSqlMajor-$runId"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$regressionSql = Join-Path $workRoot "regression.sql"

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

$installedDepFiles = [Collections.Generic.List[string]]::new()
$started = $false

try {
    # Stage only the same-PG immutable pg_cron original fetched and validated by the workflow.
    . (Join-Path $PSScriptRoot "../../../scripts/pgfr-cron-smoke.ps1")
    Install-PgfrLockedCron -PgRoot $PgRoot -PostgreSqlMajor $PostgreSqlMajor -InstalledFiles $installedDepFiles
    $shareExtDir = Join-Path $PgRoot "share/extension"

    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed with exit code $LASTEXITCODE"
    }

    $pgOpts = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_cron,pg_stat_statements -c cron.database_name=postgres -c cron.use_background_workers=on -c max_worker_processes=20"
    & $pgCtl -D $dataDir -l $logFile -o $pgOpts -w start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_ctl start failed with exit code $LASTEXITCODE"
    }
    $started = $true
    Wait-Postgres

    $sql = @'
\set ON_ERROR_STOP on

CREATE EXTENSION pg_cron;
CREATE EXTENSION pg_stat_statements;
CREATE EXTENSION pgfr_record;

DO $$
DECLARE
    v_extversion text;
    v_job_count integer;
    v_snap_before bigint;
    v_snap_after bigint;
    v_health_rows integer;
    v_jobs_after_disable integer;
BEGIN
    SELECT extversion INTO v_extversion
    FROM pg_extension
    WHERE extname = 'pgfr_record';

    IF v_extversion IS DISTINCT FROM '2.32.1' THEN
        RAISE EXCEPTION 'Expected pgfr_record extversion 2.32.1, got %', v_extversion;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'pgfr_record') THEN
        RAISE EXCEPTION 'Expected schema pgfr_record to exist';
    END IF;

    SELECT count(*) INTO v_job_count
    FROM cron.job
    WHERE jobname LIKE 'pgfr_%';

    IF v_job_count < 4 THEN
        RAISE EXCEPTION 'Expected at least 4 pgfr_* cron jobs after install, got %', v_job_count;
    END IF;

    SELECT count(*) INTO v_snap_before FROM pgfr_record.snapshots;
    IF v_snap_before < 1 THEN
        RAISE EXCEPTION 'Expected at least 1 initial snapshot row, got %', v_snap_before;
    END IF;

    PERFORM pgfr_record.snapshot();

    SELECT count(*) INTO v_snap_after FROM pgfr_record.snapshots;
    IF v_snap_after <= v_snap_before THEN
        RAISE EXCEPTION 'Expected pgfr_record.snapshot() to add a row (before=%, after=%)', v_snap_before, v_snap_after;
    END IF;

    SELECT count(*) INTO v_health_rows FROM pgfr_record.health_check();
    IF v_health_rows < 1 THEN
        RAISE EXCEPTION 'Expected pgfr_record.health_check() to return rows, got %', v_health_rows;
    END IF;

    PERFORM pgfr_record.disable();
    SELECT count(*) INTO v_jobs_after_disable
    FROM cron.job
    WHERE jobname LIKE 'pgfr_%';

    IF v_jobs_after_disable <> 0 THEN
        RAISE EXCEPTION 'Expected 0 pgfr_* cron jobs after disable(), got %', v_jobs_after_disable;
    END IF;

    PERFORM pgfr_record.enable();
    SELECT count(*) INTO v_job_count
    FROM cron.job
    WHERE jobname LIKE 'pgfr_%';

    IF v_job_count < 4 THEN
        RAISE EXCEPTION 'Expected at least 4 pgfr_* cron jobs after re-enable(), got %', v_job_count;
    END IF;

    PERFORM pgfr_record.disable();
END;
$$;

DROP EXTENSION pgfr_record;
DROP EXTENSION pg_stat_statements;
DROP EXTENSION pg_cron;
'@

    [IO.File]::WriteAllText($regressionSql, $sql, [Text.UTF8Encoding]::new($false))

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $regressionSql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pgfr_record smoke test SQL failed with exit code $LASTEXITCODE"
    }

    Write-Host "pgfr_record smoke test passed for PostgreSQL $PostgreSqlMajor"
}
finally {
    if ($started) {
        try {
            & $pgCtl -D $dataDir -m immediate -w stop | Out-Null
        }
        catch {
            Write-Warning "Failed to stop temporary PostgreSQL cluster cleanly: $_"
        }
    }
    foreach ($installedFile in $installedDepFiles) {
        if (Test-Path -LiteralPath $installedFile) {
            Remove-Item -LiteralPath $installedFile -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
