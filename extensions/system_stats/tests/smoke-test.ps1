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
    throw 'Untrusted system_stats SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('system_stats-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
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

    # Note: PostgreSQL on Windows drops Administrator privileges via CreateRestrictedToken,
    # so WMI Win32_Volume (pg_sys_disk_info) may return 0 rows under a restricted token.
    # Assert >= 1 row for the core OS/CPU/memory/process functions and exercise all 10
    # exported pg_sys_* functions to verify they execute cleanly without error.
    $sqlBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
CREATE EXTENSION system_stats;
DO $$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'system_stats') IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong system_stats extension version';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'monitor_system_stats') THEN
        RAISE EXCEPTION 'Expected monitor_system_stats role was not created';
    END IF;
    IF (SELECT count(*) FROM pg_sys_os_info()) < 1 THEN
        RAISE EXCEPTION 'pg_sys_os_info() returned no rows';
    END IF;
    IF (SELECT count(*) FROM pg_sys_cpu_info()) < 1 THEN
        RAISE EXCEPTION 'pg_sys_cpu_info() returned no rows';
    END IF;
    IF (SELECT count(*) FROM pg_sys_memory_info()) < 1 THEN
        RAISE EXCEPTION 'pg_sys_memory_info() returned no rows';
    END IF;
    IF (SELECT count(*) FROM pg_sys_process_info()) < 1 THEN
        RAISE EXCEPTION 'pg_sys_process_info() returned no rows';
    END IF;
    IF (SELECT count(*) FROM pg_sys_cpu_memory_by_process()) < 1 THEN
        RAISE EXCEPTION 'pg_sys_cpu_memory_by_process() returned no rows';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_sys_network_info()
        WHERE ipv4_address IS NULL OR ipv4_address !~ '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
    ) THEN
        RAISE EXCEPTION 'pg_sys_network_info() returned malformed ipv4_address';
    END IF;
END $$;
-- Standalone per-function queries (including repeated network_info before os_info to catch heap corruption)
SELECT count(*) AS network_rows_1 FROM pg_sys_network_info();
SELECT count(*) AS network_rows_2 FROM pg_sys_network_info();
SELECT count(*) AS os_rows FROM pg_sys_os_info();
SELECT count(*) AS cpu_rows FROM pg_sys_cpu_info();
SELECT count(*) AS memory_rows FROM pg_sys_memory_info();
SELECT count(*) AS disk_rows FROM pg_sys_disk_info();
SELECT count(*) AS load_avg_rows FROM pg_sys_load_avg_info();
SELECT count(*) AS cpu_usage_rows FROM pg_sys_cpu_usage_info();
SELECT count(*) AS io_analysis_rows FROM pg_sys_io_analysis_info();
SELECT count(*) AS process_rows FROM pg_sys_process_info();
SELECT count(*) AS proc_mem_rows FROM pg_sys_cpu_memory_by_process();
-- Combined multi-function query
SELECT 'pg_sys_os_info' AS fn, count(*) AS rows FROM pg_sys_os_info()
UNION ALL SELECT 'pg_sys_cpu_info', count(*) FROM pg_sys_cpu_info()
UNION ALL SELECT 'pg_sys_memory_info', count(*) FROM pg_sys_memory_info()
UNION ALL SELECT 'pg_sys_disk_info', count(*) FROM pg_sys_disk_info()
UNION ALL SELECT 'pg_sys_load_avg_info', count(*) FROM pg_sys_load_avg_info()
UNION ALL SELECT 'pg_sys_cpu_usage_info', count(*) FROM pg_sys_cpu_usage_info()
UNION ALL SELECT 'pg_sys_io_analysis_info', count(*) FROM pg_sys_io_analysis_info()
UNION ALL SELECT 'pg_sys_process_info', count(*) FROM pg_sys_process_info()
UNION ALL SELECT 'pg_sys_network_info', count(*) FROM pg_sys_network_info()
UNION ALL SELECT 'pg_sys_cpu_memory_by_process', count(*) FROM pg_sys_cpu_memory_by_process()
ORDER BY 1;
DROP EXTENSION system_stats;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'system_stats SQL smoke failed' }
    Write-Host "PASS: system_stats PG$PostgreSqlMajor functional smoke test"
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
