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
    throw 'Untrusted pg_stat_monitor SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '[.\s]')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pg-stat-monitor-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
New-Item -Path $root -ItemType Directory -Force | Out-Null

$pgCtl = Join-Path $bin 'pg_ctl.exe'
$psql = Join-Path $bin 'psql.exe'
$psqlArgs = @(
    '-h', '127.0.0.1',
    '-p', $PgPort,
    '-U', 'postgres',
    '-d', 'postgres',
    '-X',
    '-v', 'ON_ERROR_STOP=1',
    '-c', 'SET statement_timeout = 30000'
)
$serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_stat_monitor"

$startAttempted = $false
$passed = $false
try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw 'initdb failed'
    }

    $startAttempted = $true
    & $pgCtl -D $data -l $log -o $serverOptions -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'Server startup failed'
    }

    $sql = @"
SET TIME ZONE 'UTC';
CREATE EXTENSION pg_stat_monitor;

DO `$`$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'pg_stat_monitor')
        IS DISTINCT FROM '$expectedSqlVersion' THEN
        RAISE EXCEPTION 'Expected pg_stat_monitor SQL version $expectedSqlVersion';
    END IF;
END
`$`$;

SELECT pg_stat_monitor_version();
SELECT pg_stat_monitor_reset();

CREATE TABLE public.pgextwin_monitor_test(id integer PRIMARY KEY, amount integer);
INSERT INTO public.pgextwin_monitor_test VALUES (1, 10), (2, 20);
UPDATE public.pgextwin_monitor_test SET amount = 30 WHERE id = 2;
DELETE FROM public.pgextwin_monitor_test WHERE id = 1;
SELECT count(*) AS pgextwin_marker FROM public.pgextwin_monitor_test WHERE amount > 0;
SELECT pg_sleep(0.2);

DO `$`$
DECLARE
    observed bigint;
    buckets integer;
BEGIN
    SELECT coalesce(sum(calls), 0), count(DISTINCT bucket)
    INTO observed, buckets
    FROM pg_stat_monitor
    WHERE query LIKE '%pgextwin_monitor_test%';

    IF observed < 1 OR buckets < 1 THEN
        RAISE EXCEPTION 'Expected monitored statements for pgextwin_monitor_test, got calls=%, buckets=%', observed, buckets;
    END IF;
END
`$`$;

DROP TABLE public.pgextwin_monitor_test;
DROP EXTENSION pg_stat_monitor;
"@
    $sql | & $psql @psqlArgs -f -
    if ($LASTEXITCODE -ne 0) {
        throw 'pg_stat_monitor smoke failed'
    }

    $passed = $true
} finally {
    try {
        if ($startAttempted -and (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
            & $pgCtl -D $data -m immediate -w stop
            if ($LASTEXITCODE -ne 0 -and $passed) {
                $passed = $false
                throw 'Could not stop the smoke test server'
            }
        }
    } finally {
        if (-not $passed -and (Test-Path -LiteralPath $log)) {
            Get-Content -LiteralPath $log -Tail 120
        }
        if ($passed -and (Test-Path -LiteralPath $root)) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "PASS: pg_stat_monitor PG$PostgreSqlMajor functional smoke test"
