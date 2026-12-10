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

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major for timeseries: $PostgreSqlMajor"
}

$dependencies = @(
    @{
        Name = "pg_cron"
        Version = "v1.6.8"
        ReleaseTag = "pg_cron/v1.6.8-windows.1"
        DllName = "pg_cron.dll"
        ControlName = "pg_cron.control"
        SqlGlob = "pg_cron--*.sql"
        Checksums = @{
            15 = "b273220de7f744218900124b7f851caefd7cc792eec2f9fe080dd8d8a194c317"
            16 = "88d66d7341c5c1fe842284735e06745d2bd7b15b846a09e3b5b679fb3bb8041d"
            17 = "378f7386de458efcdc4cf5f8bef2dfe119c89aeea43f4cefda1adfd3bada4c9c"
            18 = "7dbfd609175efe0dfeeefdc84c3b5d16b492ae583e535a4e323a77c02ba6c912"
        }
    },
    @{
        Name = "pg_partman"
        Version = "v5.5.1"
        ReleaseTag = "pg_partman/v5.5.1-windows.1"
        DllName = "pg_partman_bgw.dll"
        ControlName = "pg_partman.control"
        SqlGlob = "pg_partman--*.sql"
        Checksums = @{
            15 = "e0fbbf8216e1be0e29bd56bac5567be879bbbcd79bf1af4929315ec6ea5baf2b"
            16 = "a3e090f89628696880670ae0e7887f3613a7065616407f2cd8ed836c97ea28d5"
            17 = "c14becdac532ccea40c237944fc849f541c3f90bb5650fd433096746e126c2a7"
            18 = "6a827d38ffde650cb072ebcc7b680dcb893e6a82f0d991d1478515806e6f271f"
        }
    }
)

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
    # Stage the required pg_cron and pg_partman runtime dependencies from central
    # pgextwin/build releases with strict SHA-256 verification before starting PostgreSQL.
    $shareExtDir = Join-Path $PgRoot "share\extension"
    foreach ($dep in $dependencies) {
        $depName = $dep.Name
        $depVersion = $dep.Version
        $depTag = $dep.ReleaseTag
        $expectedSha256 = $dep.Checksums[$PostgreSqlMajor]
        $zipName = "$depName-$depVersion-pg$PostgreSqlMajor-windows-x64.zip"
        $depZip = Join-Path $workRoot $zipName
        $depExtractDir = Join-Path $workRoot "$depName-extract"
        $depUrl = "https://github.com/pgextwin/build/releases/download/$depTag/$zipName"

        $downloaded = $false
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            try {
                Invoke-WebRequest -Uri $depUrl -OutFile $depZip -MaximumRedirection 5 -ErrorAction Stop
                $downloaded = $true
                break
            }
            catch {
                if ($attempt -eq 3) {
                    throw "Failed to download required $depName package from $depUrl after 3 attempts: $_"
                }
                Start-Sleep -Seconds (2 * $attempt)
            }
        }
        if (-not $downloaded -or -not (Test-Path -LiteralPath $depZip)) {
            throw "Required $depName archive was not downloaded: $depZip"
        }

        $actualSha256 = (Get-FileHash -LiteralPath $depZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha256 -cne $expectedSha256) {
            throw "SHA-256 mismatch for $depName PG$PostgreSqlMajor archive: expected $expectedSha256, got $actualSha256"
        }

        Expand-Archive -LiteralPath $depZip -DestinationPath $depExtractDir -Force

        $dllFile = Get-ChildItem -Path $depExtractDir -Filter $dep.DllName -Recurse -File | Select-Object -First 1
        if ($null -eq $dllFile) {
            throw "Extracted $depName archive did not contain $($dep.DllName)."
        }
        $targetDll = Join-Path $PgRoot "lib\$($dep.DllName)"
        if (-not (Test-Path -LiteralPath $targetDll)) {
            Copy-Item -LiteralPath $dllFile.FullName -Destination $targetDll -Force
            $installedDependencyFiles.Add($targetDll)
        }

        $shareFiles = @(Get-ChildItem -Path $depExtractDir -Recurse -File | Where-Object {
            $_.Name -eq $dep.ControlName -or $_.Name -like $dep.SqlGlob
        })
        if ($shareFiles.Count -lt 2) {
            throw "Extracted $depName archive did not contain $($dep.ControlName) and SQL scripts."
        }
        foreach ($file in $shareFiles) {
            $dest = Join-Path $shareExtDir $file.Name
            if (-not (Test-Path -LiteralPath $dest)) {
                Copy-Item -LiteralPath $file.FullName -Destination $dest -Force
                $installedDependencyFiles.Add($dest)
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
