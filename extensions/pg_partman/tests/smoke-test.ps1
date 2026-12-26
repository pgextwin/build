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
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw 'Untrusted pg_partman version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$pgVersion = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

$initdb = Join-Path $bin 'initdb.exe'
$pgctl = Join-Path $bin 'pg_ctl.exe'
$ready = Join-Path $bin 'pg_isready.exe'
$psql = Join-Path $bin 'psql.exe'
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }

# Cluster 1: SQL-only usage without shared_preload_libraries.
$sqlRoot = Join-Path $tempRoot ("pgextwin-partman-sql-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$sqlData = Join-Path $sqlRoot 'data'
$sqlLog = Join-Path $sqlRoot 'server.log'
$sqlFile = Join-Path $sqlRoot 'smoke.sql'
[void][IO.Directory]::CreateDirectory($sqlRoot)

$sqlStartAttempted = $false
$sqlPassed = $false
try {
    & $initdb -D $sqlData -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw 'SQL-only initdb failed'
    }

    $sqlStartAttempted = $true
    & $pgctl -D $sqlData -l $sqlLog -o "-p $PgPort -c listen_addresses=127.0.0.1" -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'SQL-only PostgreSQL start failed'
    }

    $ok = $false
    for ($i = 0; $i -lt 45; $i++) {
        & $ready -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) {
            $ok = $true
            break
        }
        Start-Sleep -Seconds 2
    }
    if (-not $ok) {
        throw 'SQL-only pg_isready timeout'
    }

    $sqlScript = @"
SET TIME ZONE 'UTC';
CREATE SCHEMA partman;
CREATE EXTENSION pg_partman SCHEMA partman;
DO `$`$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'pg_partman')
        IS DISTINCT FROM '$expectedVersion' THEN
        RAISE EXCEPTION 'Expected pg_partman version $expectedVersion';
    END IF;
END `$`$;
CREATE TABLE public.pgextwin_partman_test (
    id integer NOT NULL, ts timestamptz NOT NULL, amount integer NOT NULL
) PARTITION BY RANGE(ts);
DO `$`$
BEGIN
  IF NOT partman.create_parent(
    p_parent_table := 'public.pgextwin_partman_test',
    p_control := 'ts', p_interval := '1 day',
    p_premake := 3, p_jobmon := false
  ) THEN RAISE EXCEPTION 'create_parent returned false'; END IF;
END `$`$;
INSERT INTO public.pgextwin_partman_test VALUES(1,now(),10),(2,now(),20);
SELECT partman.run_maintenance(p_parent_table := 'public.pgextwin_partman_test',p_jobmon := false);
DO `$`$
DECLARE r integer; n integer; total integer;
BEGIN
  SELECT count(*),sum(amount) INTO r,total FROM public.pgextwin_partman_test;
  IF r<>2 OR total<>30 THEN RAISE EXCEPTION 'Partition row mismatch'; END IF;
  SELECT count(*) INTO n FROM pg_inherits WHERE inhparent='public.pgextwin_partman_test'::regclass;
  IF n<2 THEN RAISE EXCEPTION 'Missing child partitions'; END IF;
  SELECT count(*) INTO n FROM public.pgextwin_partman_test
   WHERE tableoid <> 'public.pgextwin_partman_test'::regclass;
  IF n<>2 THEN RAISE EXCEPTION 'Row routing failed'; END IF;
END `$`$;
DROP TABLE public.pgextwin_partman_test CASCADE;
DROP EXTENSION pg_partman CASCADE;
DROP SCHEMA partman CASCADE;
"@
    [IO.File]::WriteAllText($sqlFile, $sqlScript, [Text.UTF8Encoding]::new($false))

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) {
        throw 'pg_partman SQL-only functional assertions failed'
    }
    $sqlPassed = $true
    Write-Host 'PASS: SQL-only partition maintenance, row routing and cleanup.'
} finally {
    try {
        if ($sqlStartAttempted -and (Test-Path -LiteralPath (Join-Path $sqlData 'postmaster.pid'))) {
            & $pgctl -D $sqlData -m immediate -w stop
            if ($LASTEXITCODE -ne 0 -and $sqlPassed) {
                $sqlPassed = $false
                throw 'Could not stop the SQL-only smoke test server'
            }
        }
    } finally {
        if (-not $sqlPassed -and (Test-Path -LiteralPath $sqlLog)) {
            Get-Content -LiteralPath $sqlLog -Tail 250
        }
        if ($sqlPassed -and (Test-Path -LiteralPath $sqlRoot)) {
            Remove-Item -LiteralPath $sqlRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# Cluster 2: 4-phase optional native BGW lifecycle (replenishment, denied role, clean restart, crash recovery).
$bgwRoot = Join-Path $tempRoot ("pgextwin-partman-bgw-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$bgwData = Join-Path $bgwRoot 'data'
$log = Join-Path $bgwRoot 'bgw.log'
$deniedLog = Join-Path $bgwRoot 'bgw-denied.log'
$restartLog = Join-Path $bgwRoot 'bgw-restart.log'
$crashLog = Join-Path $bgwRoot 'bgw-crash.log'
$bgwSql = Join-Path $bgwRoot 'bgw-prep.sql'
[void][IO.Directory]::CreateDirectory($bgwRoot)

$bgwStartAttempted = $false
$bgwPassed = $false
try {
    & $initdb -D $bgwData -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW cluster initdb failed'
    }

    $bgwStartAttempted = $true
    & $pgctl -D $bgwData -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW cluster initial server start failed'
    }

    @'
CREATE ROLE partman_maintainer LOGIN;
CREATE SCHEMA partman;
CREATE EXTENSION pg_partman SCHEMA partman;
GRANT CONNECT ON DATABASE postgres TO partman_maintainer;
GRANT USAGE ON SCHEMA partman TO partman_maintainer;
GRANT EXECUTE ON ALL ROUTINES IN SCHEMA partman TO partman_maintainer;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA partman TO partman_maintainer;
GRANT CREATE ON SCHEMA public TO partman_maintainer;
CREATE TABLE public.pgextwin_bgw_parent(id int NOT NULL, ts timestamptz NOT NULL)
  PARTITION BY RANGE(ts);
ALTER TABLE public.pgextwin_bgw_parent OWNER TO partman_maintainer;
SET TIME ZONE 'UTC';
SELECT partman.create_parent(
  p_parent_table := 'public.pgextwin_bgw_parent',
  p_control := 'ts', p_interval := '1 day', p_premake := 1, p_jobmon := false
);
-- pg_partman intentionally skips empty partition sets; seed an actual routed row
-- so maintenance computes a non-NULL current_partition_timestamp.
INSERT INTO public.pgextwin_bgw_parent(id,ts) VALUES (1,now());
'@ | Set-Content -LiteralPath $bgwSql -Encoding utf8
    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -f $bgwSql
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW least-privilege setup failed'
    }

    # Deliberately remove the highest-numbered future child, then require
    # background maintenance to replenish the set without a manual call.
    $countCmd = "SELECT count(*) FROM pg_inherits WHERE inhparent='public.pgextwin_bgw_parent'::regclass"
    $expected = [int]((& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -At -v ON_ERROR_STOP=1 -c $countCmd | Select-Object -Last 1).Trim())
    if ($expected -lt 2) {
        throw "Expected multiple children before removal, found $expected"
    }

    @'
DO $$
DECLARE target regclass;
BEGIN
  SELECT inhrelid::regclass INTO target FROM pg_inherits
    WHERE inhparent = 'public.pgextwin_bgw_parent'::regclass
    ORDER BY inhrelid::regclass::text DESC LIMIT 1;
  IF target IS NULL THEN RAISE EXCEPTION 'No removable child'; END IF;
  EXECUTE format('DROP TABLE %s', target);
END $$;
'@ | Set-Content -LiteralPath $bgwSql -Encoding utf8
    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -f $bgwSql
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not remove future child for BGW test'
    }

    # Initial child partitions were created by the setup superuser. Grant
    # read access ONLY to this test parent's children, not all public tables.
    @'
DO $$
DECLARE child record;
BEGIN
  FOR child IN SELECT inhrelid::regclass AS table_name FROM pg_inherits
               WHERE inhparent='public.pgextwin_bgw_parent'::regclass
  LOOP
    EXECUTE format('GRANT SELECT ON %s TO partman_maintainer', child.table_name);
  END LOOP;
END $$;
'@ | Set-Content -LiteralPath $bgwSql -Encoding utf8
    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -f $bgwSql
    if ($LASTEXITCODE -ne 0) {
        throw 'Scoped child grants failed'
    }

    $remaining = [int]((& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -At -v ON_ERROR_STOP=1 -c $countCmd | Select-Object -Last 1).Trim())
    if ($remaining -ne $expected - 1) {
        throw 'Controlled child removal failed'
    }

    # Phase 1: Restart with BGW preloaded and verify automatic partition replenishment.
    & $pgctl -D $bgwData -m fast -w stop
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW initial stop failed'
    }

    $opts = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_partman_bgw -c pg_partman_bgw.dbname=postgres -c pg_partman_bgw.role=partman_maintainer -c pg_partman_bgw.interval=2 -c pg_partman_bgw.jobmon=off -c log_min_messages=debug1"
    & $pgctl -D $bgwData -l $log -o $opts -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW shared preload startup failed'
    }

    $success = $false
    $recovered = 0
    for ($i = 0; $i -lt 45; $i++) {
        Start-Sleep -Seconds 2
        $text = Get-Content -LiteralPath $log -Raw
        if ($text -match 'FATAL:|permission denied|could not load library') {
            throw 'BGW failed to start, connect or maintain partitions with non-superuser role'
        }
        $called = ($text -match 'run_maintenance_proc' -and $text -match 'called by role partman_maintainer')
        $out = @(& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -At -v ON_ERROR_STOP=1 -c $countCmd)
        if ($LASTEXITCODE -ne 0) {
            throw 'Failed to query partition catalog during BGW test'
        }
        $recovered = [int]($out | Select-Object -Last 1).Trim()
        if ($called -and $recovered -ge $expected) {
            $success = $true
            break
        }
    }
    if (-not $success) {
        throw "BGW did not replenish partitions as non-superuser within 90 seconds: expected=$expected actual=$recovered"
    }
    Write-Host 'PASS: preload, non-superuser dynamic BGW and scheduled maintenance invocation.'

    # Phase 2: Denied non-superuser role must fail authorization while PostgreSQL stays healthy.
    @'
CREATE ROLE pgextwin_bgw_denied LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
DO $$
BEGIN
  IF (SELECT rolsuper FROM pg_roles WHERE rolname='partman_maintainer')
     OR (SELECT rolsuper FROM pg_roles WHERE rolname='pgextwin_bgw_denied')
     OR has_schema_privilege('pgextwin_bgw_denied','partman','USAGE')
  THEN
     RAISE EXCEPTION 'BGW least privilege / denied-role guard is invalid';
  END IF;
END $$;
'@ | Set-Content -LiteralPath $bgwSql -Encoding utf8
    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -f $bgwSql
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW forbidden-role ACL setup failed'
    }

    & $pgctl -D $bgwData -m fast -w stop
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW graceful stop failed'
    }

    $deniedOpts = $opts.Replace('pg_partman_bgw.role=partman_maintainer', 'pg_partman_bgw.role=pgextwin_bgw_denied')
    & $pgctl -D $bgwData -l $deniedLog -o $deniedOpts -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW denied-role server start failed'
    }

    $negativeObserved = $false
    for ($i = 0; $i -lt 35; $i++) {
        Start-Sleep -Seconds 2
        $delta = if (Test-Path -LiteralPath $deniedLog) { Get-Content -LiteralPath $deniedLog -Raw } else { '' }
        if ($delta -match 'permission denied' -and $delta -match 'pgextwin_bgw_denied') {
            $negativeObserved = $true
            break
        }
    }
    if (-not $negativeObserved) {
        throw 'BGW denied role did not produce the expected authorization failure'
    }
    & $ready -h 127.0.0.1 -p $PgPort -q
    if ($LASTEXITCODE -ne 0) {
        throw 'A denied BGW role stopped the healthy PostgreSQL server'
    }
    Write-Host 'PASS: explicitly denied, non-superuser BGW cannot perform maintenance and PostgreSQL stays available.'

    # Phase 3: Clean restart re-registers and executes BGW under partman_maintainer.
    & $pgctl -D $bgwData -m fast -w stop
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW denied-role cleanup stop failed'
    }

    & $pgctl -D $bgwData -l $restartLog -o $opts -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW normal restart failed'
    }

    $restartOK = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 2
        $delta = if (Test-Path -LiteralPath $restartLog) { Get-Content -LiteralPath $restartLog -Raw } else { '' }
        if ($delta -match 'run_maintenance_proc' -and $delta -match 'called by role partman_maintainer') {
            $restartOK = $true
            break
        }
        if ($delta -match 'FATAL:|permission denied|could not load library') {
            throw 'BGW normal restart failed an operational or authorization check'
        }
    }
    if (-not $restartOK) {
        throw 'No scheduled BGW maintenance after a clean PostgreSQL restart'
    }
    Write-Host 'PASS: clean stop/restart re-registers and executes the BGW.'

    # Phase 4: Immediate shutdown crash recovery and fresh unprivileged BGW maintenance.
    & $pgctl -D $bgwData -m immediate -w stop
    if ($LASTEXITCODE -ne 0) {
        throw 'Controlled immediate PostgreSQL shutdown failed'
    }

    & $pgctl -D $bgwData -l $crashLog -o $opts -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'BGW post-crash server recovery/start failed'
    }

    $crashOK = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 2
        $delta = if (Test-Path -LiteralPath $crashLog) { Get-Content -LiteralPath $crashLog -Raw } else { '' }
        $replayed = $delta -match 'database system was interrupted|automatic recovery in progress|redo starts at'
        $worker = $delta -match 'run_maintenance_proc' -and $delta -match 'called by role partman_maintainer'
        if ($replayed -and $worker) {
            $crashOK = $true
            break
        }
        if ($delta -match 'FATAL:|permission denied|could not load library') {
            throw 'BGW post-crash startup reported an unrecoverable error'
        }
    }
    if (-not $crashOK) {
        throw 'BGW failed to resume scheduled work after PostgreSQL crash recovery'
    }
    & $ready -h 127.0.0.1 -p $PgPort -q
    if ($LASTEXITCODE -ne 0) {
        throw 'Post-crash PostgreSQL is unavailable'
    }
    $bgwPassed = $true
    Write-Host 'PASS: controlled immediate stop, crash recovery and fresh unprivileged BGW maintenance.'
} finally {
    try {
        if ($bgwStartAttempted -and (Test-Path -LiteralPath (Join-Path $bgwData 'postmaster.pid'))) {
            & $pgctl -D $bgwData -m immediate -w stop
            if ($LASTEXITCODE -ne 0 -and $bgwPassed) {
                $bgwPassed = $false
                throw 'Could not stop the BGW smoke test server'
            }
        }
    } finally {
        if (-not $bgwPassed) {
            foreach ($path in @($log, $deniedLog, $restartLog, $crashLog)) {
                if (Test-Path -LiteralPath $path) {
                    Write-Host "BGW stage log: $path"
                    Get-Content -LiteralPath $path -Tail 100
                }
            }
        }
        if ($bgwPassed -and (Test-Path -LiteralPath $bgwRoot)) {
            Remove-Item -LiteralPath $bgwRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "PASS: pg_partman PG$PostgreSqlMajor SQL-only AND opt-in BGW 4-phase functional smoke test"
