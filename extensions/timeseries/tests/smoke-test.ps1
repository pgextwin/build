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
    throw "Unsupported PostgreSQL major for timeseries: $PostgreSqlMajor"
}

# Only files prepared from the two authenticated, same-PG Private artifacts are accepted.
. (Join-Path $PSScriptRoot '../../../scripts/f07-timeseries-context.ps1')
Assert-F07IsolatedContext
$depStage = [Environment]::GetEnvironmentVariable('F07_VERIFIED_STAGE','Process')
if ([string]::IsNullOrEmpty($depStage) -or -not [IO.Path]::IsPathFullyQualified($depStage)) { throw 'Verified F07 dependency stage missing' }
$depStage = (Get-Item -LiteralPath $depStage).FullName

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "timeseries-pg$PostgreSqlMajor-$runId"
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

$installedDependencyFiles = [Collections.Generic.List[string]]::new()
$started = $false

try {
    # Refuse pre-existing target files; every byte must be installed from the verified stage.
    $witnessPath = Join-Path $depStage 'F07-DEPENDENCIES.json'
    $witness = Get-Content -LiteralPath $witnessPath -Raw | ConvertFrom-Json -AsHashtable -Depth 24
    if ($witness.schema -cne 'pgextwin.f07-timeseries-stage/v1' -or
        $witness.lockSHA256 -cne $env:F07_VERIFIED_LOCK -or
        $witness.pgMajor -ne $PostgreSqlMajor -or $witness.publicationAuthorized -ne $false -or
        @($witness.providers.Keys).Count -ne 2 -or
        -not $witness.providers.Contains('pg_cron') -or -not $witness.providers.Contains('pg_partman')) {
        throw 'Invalid verified F07 dependency stage identity'
    }
    foreach ($name in @('pg_cron','pg_partman')) {
        $provider = $witness.providers[$name]
        $native = if ($name -ceq 'pg_cron') { 'lib/pg_cron.dll' } else { 'lib/pg_partman_bgw.dll' }
        $requiredCount = if ($name -ceq 'pg_cron') { 10 } else { 104 }
        if ($provider.files.Count -ne $requiredCount -or -not $provider.files.Contains($native)) {
            throw "Wrong exact F07 dependency file count or DLL for $name"
        }
        foreach ($p in $provider.files.Keys) {
            $shape = '^share/extension/' + [regex]::Escape($name) + '(?:[.]control|--[0-9A-Za-z._-]+[.]sql)$'
            if ($p -cne $native -and $p -cnotmatch $shape) { throw "Unexpected F07 dependency path for $name" }
            $source = Get-Item -LiteralPath (Join-Path (Join-Path $depStage $name) $p)
            if ($source.PSIsContainer -or ($source.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash.ToLowerInvariant() -cne $provider.files[$p]) {
                throw "F07 dependency source bytes differ for $p"
            }
            $dest = Join-Path $PgRoot $p
            if (Test-Path -LiteralPath $dest) { throw "F07 dependency path exists before smoke: $p" }
            $installedDependencyFiles.Add($dest)
            Copy-Item -LiteralPath $source.FullName -Destination $dest
            if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant() -cne $provider.files[$p]) {
                throw "F07 installed dependency bytes differ for $p"
            }
        }
    }

    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_cron -c cron.database_name=postgres -c cron.use_background_workers=on -c max_worker_processes=20"
    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL for timeseries smoke test."
    }
    $started = $true

    Wait-Postgres

    @'
-- 1. Create required dependencies first, then timeseries, and verify version and cron jobs.
CREATE EXTENSION pg_partman;
CREATE EXTENSION pg_cron;
CREATE EXTENSION timeseries;

DO $test$
DECLARE
    v text;
    job_count integer;
BEGIN
    SELECT extversion INTO v FROM pg_extension WHERE extname = 'timeseries';
    IF v IS DISTINCT FROM '0.2.1' THEN
        RAISE EXCEPTION 'Expected timeseries version 0.2.1, got %', v;
    END IF;

    SELECT count(*) INTO job_count
    FROM cron.job
    WHERE jobname IN ('partman-maintenance', 'timeseries-compression');
    IF job_count <> 2 THEN
        RAISE EXCEPTION 'Expected 2 timeseries cron jobs, got %', job_count;
    END IF;
END $test$;

-- 2. Partitioning, retention policy, lead time, and maintenance workflow.
CREATE TABLE public.measurements (
    metric_name text,
    metric_value numeric,
    metric_time timestamptz NOT NULL
) PARTITION BY RANGE (metric_time);

SELECT enable_ts_table('public.measurements');

DO $test$
DECLARE
    cfg record;
    pc record;
    part_count bigint;
    prev_ret interval;
    prev_lead interval;
    fewer_count bigint;
BEGIN
    SELECT partition_duration, partition_lead_time INTO cfg
    FROM ts_config
    WHERE table_id = 'public.measurements'::regclass;
    IF cfg.partition_duration IS DISTINCT FROM INTERVAL '7 days'
       OR cfg.partition_lead_time IS DISTINCT FROM INTERVAL '1 month' THEN
        RAISE EXCEPTION 'Unexpected default ts_config: duration=%, lead=%',
            cfg.partition_duration, cfg.partition_lead_time;
    END IF;

    SELECT partition_interval, premake INTO pc
    FROM part_config
    WHERE parent_table = 'public.measurements';
    IF pc.partition_interval IS DISTINCT FROM '7 days' OR pc.premake IS DISTINCT FROM 5 THEN
        RAISE EXCEPTION 'Unexpected part_config: interval=%, premake=%',
            pc.partition_interval, pc.premake;
    END IF;

    SELECT count(*) INTO part_count FROM ts_part_info;
    IF part_count <= 10 THEN
        RAISE EXCEPTION 'Expected > 10 partitions in ts_part_info, got %', part_count;
    END IF;

    PERFORM set_ts_retention_policy('public.measurements', INTERVAL '90 days');
    SELECT retention_duration INTO prev_ret
    FROM ts_config
    WHERE table_id = 'public.measurements'::regclass;
    IF prev_ret IS DISTINCT FROM INTERVAL '90 days' THEN
        RAISE EXCEPTION 'Expected retention_duration 90 days, got %', prev_ret;
    END IF;

    SELECT clear_ts_retention_policy('public.measurements') INTO prev_ret;
    IF prev_ret IS DISTINCT FROM INTERVAL '90 days' THEN
        RAISE EXCEPTION 'Expected clear_ts_retention_policy to return 90 days, got %', prev_ret;
    END IF;

    SELECT set_ts_lead_time('public.measurements', INTERVAL '1 day') INTO prev_lead;
    IF prev_lead IS DISTINCT FROM INTERVAL '1 month' THEN
        RAISE EXCEPTION 'Expected previous lead time 1 month, got %', prev_lead;
    END IF;

    PERFORM set_ts_retention_policy('public.measurements', INTERVAL '1 day');
    PERFORM run_maintenance();

    SELECT count(*) INTO fewer_count FROM ts_part_info;
    IF fewer_count >= 10 THEN
        RAISE EXCEPTION 'Expected < 10 partitions after retention maintenance, got %', fewer_count;
    END IF;
END $test$;

-- 3. Analytical helpers: first(), last(), locf(), and date_bin_table().
CREATE TABLE public.events (
    user_id bigint,
    event_id bigint,
    event_time timestamptz NOT NULL,
    value double precision
) PARTITION BY RANGE (event_time);

SELECT enable_ts_table('public.events');

INSERT INTO public.events (user_id, event_id, event_time, value) VALUES
    (1, 1, '2020-11-04 15:51:02.226999-08', 1.1),
    (1, 2, '2020-11-04 15:53:02.226999-08', 1.2),
    (1, 3, '2020-11-04 15:55:02.226999-08', 1.3),
    (1, 4, '2020-11-04 15:57:02.226999-08', 1.4),
    (1, 5, '2020-11-04 15:58:02.226999-08', 1.5),
    (1, 6, '2020-11-04 15:59:02.226999-08', 1.6),
    (2, 7, '2020-11-04 15:51:02.226999-08', 1.7),
    (2, 8, '2020-11-04 15:53:02.226999-08', 1.8),
    (2, 9, '2020-11-04 15:55:02.226999-08', 1.9),
    (2, 10, '2020-11-04 15:57:02.226999-08', 2.0),
    (2, 11, '2020-11-04 15:58:02.226999-08', 2.1),
    (2, 12, '2020-11-04 15:59:02.226999-08', 2.2);

DO $test$
DECLARE
    u1_first double precision;
    u1_last double precision;
    u2_first_id bigint;
    u2_last_id bigint;
    closed_bins integer;
    open_bins integer;
    filled_locf double precision;
BEGIN
    SELECT first(value, event_time), last(value, event_time)
    INTO u1_first, u1_last
    FROM public.events
    WHERE user_id = 1;
    IF abs(u1_first - 1.1) > 1e-9 OR abs(u1_last - 1.6) > 1e-9 THEN
        RAISE EXCEPTION 'Unexpected first/last value for user 1: first=%, last=%', u1_first, u1_last;
    END IF;

    SELECT first(event_id, event_time), last(event_id, event_time)
    INTO u2_first_id, u2_last_id
    FROM public.events
    WHERE user_id = 2;
    IF u2_first_id <> 7 OR u2_last_id <> 12 THEN
        RAISE EXCEPTION 'Unexpected first/last event_id for user 2: first=%, last=%', u2_first_id, u2_last_id;
    END IF;

    WITH binned AS (
        SELECT last(user_id, value) AS top_performer,
               locf(avg(value)) OVER (ORDER BY event_time) AS locf_avg,
               event_time
        FROM date_bin_table(
            NULL::public.events,
            INTERVAL '1 minute',
            '[2020-11-04 15:50:00-08, 2020-11-04 16:00:00-08]'::tstzrange
        )
        GROUP BY 3
    )
    SELECT count(*), max(locf_avg) FILTER (WHERE event_time = '2020-11-04 15:52:00-08'::timestamptz)
    INTO closed_bins, filled_locf
    FROM binned;

    IF closed_bins <> 11 THEN
        RAISE EXCEPTION 'Expected 11 closed date_bin_table bins, got %', closed_bins;
    END IF;
    IF abs(filled_locf - 1.4) > 1e-9 THEN
        RAISE EXCEPTION 'Expected LOCF carried value 1.4 at 15:52, got %', filled_locf;
    END IF;

    SELECT count(*) INTO open_bins
    FROM (
        SELECT event_time
        FROM date_bin_table(
            NULL::public.events,
            INTERVAL '1 minute',
            '(2020-11-04 15:50:00-08, 2020-11-04 16:00:00-08)'::tstzrange
        )
        GROUP BY 1
    ) s;
    IF open_bins <> 9 THEN
        RAISE EXCEPTION 'Expected 9 open date_bin_table bins, got %', open_bins;
    END IF;
END $test$;

-- 4. Clean teardown.
DROP TABLE public.events;
DROP TABLE public.measurements;
SELECT cron.unschedule('partman-maintenance');
SELECT cron.unschedule('timeseries-compression');
DROP EXTENSION timeseries;
DROP EXTENSION pg_cron;
DROP EXTENSION pg_partman;
'@ | Set-Content -LiteralPath $regressionSql -Encoding utf8NoBOM

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $regressionSql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "timeseries functional smoke test failed on PG$PostgreSqlMajor."
    }

    Write-Host "PASS: timeseries PG$PostgreSqlMajor functional smoke test"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        & $pgCtl -D $dataDir -m fast stop
    }
    foreach ($installedFile in $installedDependencyFiles) {
        if (Test-Path -LiteralPath $installedFile) {
            Remove-Item -LiteralPath $installedFile -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
