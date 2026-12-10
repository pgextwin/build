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
    throw "Unsupported PostgreSQL major for pgbouncer_fdw: $PostgreSqlMajor"
}

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "pgbouncer_fdw-pg$PostgreSqlMajor-$runId"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$smokeSql = Join-Path $workRoot "smoke.sql"

[void][IO.Directory]::CreateDirectory($workRoot)

function Show-PostgresLog {
    if (Test-Path -LiteralPath $logFile) {
        Write-Host "----- PostgreSQL log -----"
        Get-Content -LiteralPath $logFile -Tail 200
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
    # Verify PostgreSQL contrib dblink is present in PgRoot before starting.
    $dblinkControl = Join-Path $PgRoot "share\extension\dblink.control"
    if (-not (Test-Path -LiteralPath $dblinkControl -PathType Leaf)) {
        throw "Expected bundled PostgreSQL contrib dblink.control at '$dblinkControl'."
    }

    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL for pgbouncer_fdw smoke test."
    }
    $started = $true

    Wait-Postgres

    @'
-- 1. Confirm requires = dblink is enforced when dblink is not yet installed.
DO $test$
DECLARE
    failed boolean := false;
BEGIN
    BEGIN
        EXECUTE 'CREATE EXTENSION pgbouncer_fdw';
    EXCEPTION
        WHEN undefined_object THEN
            failed := true;
    END;
    IF NOT failed THEN
        RAISE EXCEPTION 'Expected CREATE EXTENSION pgbouncer_fdw without dblink to fail';
    END IF;
END $test$;

-- 2. Install pgbouncer_fdw with CASCADE so PostgreSQL installs bundled contrib dblink first.
CREATE EXTENSION pgbouncer_fdw CASCADE;

DO $test$
DECLARE
    ext_ver text;
    dblink_present boolean;
    default_target record;
    view_count integer;
    cmd_count integer;
    public_exec_count integer;
BEGIN
    SELECT extversion INTO ext_ver
    FROM pg_extension
    WHERE extname = 'pgbouncer_fdw';
    IF ext_ver IS DISTINCT FROM '1.4.0' THEN
        RAISE EXCEPTION 'Expected pgbouncer_fdw version 1.4.0, got %', ext_ver;
    END IF;

    SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'dblink')
    INTO dblink_present;
    IF NOT dblink_present THEN
        RAISE EXCEPTION 'Expected dblink extension to be installed via CASCADE';
    END IF;

    SELECT target_host, active INTO default_target
    FROM public.pgbouncer_fdw_targets
    WHERE target_host = 'pgbouncer';
    IF NOT FOUND OR default_target.active IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Expected default active target host ''pgbouncer'' in pgbouncer_fdw_targets';
    END IF;

    SELECT count(*) INTO view_count
    FROM pg_views
    WHERE schemaname = 'public'
      AND viewname IN (
          'pgbouncer_version',
          'pgbouncer_clients',
          'pgbouncer_config',
          'pgbouncer_databases',
          'pgbouncer_dns_hosts',
          'pgbouncer_dns_zones',
          'pgbouncer_lists',
          'pgbouncer_pools',
          'pgbouncer_servers',
          'pgbouncer_sockets',
          'pgbouncer_stats',
          'pgbouncer_users'
      );
    IF view_count <> 12 THEN
        RAISE EXCEPTION 'Expected 12 pgbouncer monitoring views, found %', view_count;
    END IF;

    SELECT count(*) INTO cmd_count
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.proname LIKE 'pgbouncer_command_%';
    IF cmd_count <> 11 THEN
        RAISE EXCEPTION 'Expected 11 pgbouncer_command_* functions, found %', cmd_count;
    END IF;

    SELECT count(*) INTO public_exec_count
    FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.proname LIKE 'pgbouncer_command_%'
      AND has_function_privilege('public', p.oid, 'EXECUTE');
    IF public_exec_count <> 0 THEN
        RAISE EXCEPTION 'Expected PUBLIC EXECUTE revoked on all pgbouncer_command_* functions, found % executable', public_exec_count;
    END IF;
END $test$;

-- 3. Verify dblink_fdw foreign server/user mapping integration and view execution
--    with active targets disabled (no live PgBouncer daemon required in CI).
CREATE SERVER pgbouncer FOREIGN DATA WRAPPER dblink_fdw
    OPTIONS (host '127.0.0.1', port '6432', dbname 'pgbouncer');
CREATE USER MAPPING FOR CURRENT_USER SERVER pgbouncer
    OPTIONS (user 'postgres');

INSERT INTO public.pgbouncer_fdw_targets (target_host, active)
VALUES ('pgbouncer_secondary', false);
UPDATE public.pgbouncer_fdw_targets
SET active = false
WHERE target_host = 'pgbouncer';

DO $test$
DECLARE
    cnt bigint;
BEGIN
    SELECT count(*) INTO cnt FROM public.pgbouncer_version;
    IF cnt <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows from pgbouncer_version with no active targets, got %', cnt;
    END IF;

    SELECT count(*) INTO cnt FROM public.pgbouncer_pools;
    IF cnt <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows from pgbouncer_pools with no active targets, got %', cnt;
    END IF;

    SELECT count(*) INTO cnt FROM public.pgbouncer_stats;
    IF cnt <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows from pgbouncer_stats with no active targets, got %', cnt;
    END IF;

    SELECT count(*) INTO cnt FROM public.pgbouncer_databases;
    IF cnt <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows from pgbouncer_databases with no active targets, got %', cnt;
    END IF;

    SELECT count(*) INTO cnt FROM public.pgbouncer_clients;
    IF cnt <> 0 THEN
        RAISE EXCEPTION 'Expected 0 rows from pgbouncer_clients with no active targets, got %', cnt;
    END IF;
END $test$;

DELETE FROM public.pgbouncer_fdw_targets WHERE target_host = 'pgbouncer_secondary';

-- 4. Clean teardown.
DROP USER MAPPING FOR CURRENT_USER SERVER pgbouncer;
DROP SERVER pgbouncer;
DROP EXTENSION pgbouncer_fdw;
DROP EXTENSION dblink;
'@ | Set-Content -LiteralPath $smokeSql -Encoding utf8NoBOM

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $smokeSql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pgbouncer_fdw functional smoke test failed on PG$PostgreSqlMajor."
    }

    Write-Host "PASS: pgbouncer_fdw PG$PostgreSqlMajor functional smoke test"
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
