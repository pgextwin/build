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
    throw 'Untrusted pg_wait_sampling SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pg_wait_sampling-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_wait_sampling" start
    if ($LASTEXITCODE -ne 0) { throw 'Preload startup failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    $sqlBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
CREATE EXTENSION pg_wait_sampling;
DO $$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'pg_wait_sampling') IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pg_wait_sampling extension version';
    END IF;
END $$;
SELECT pg_sleep(0.25);
SELECT count(*) AS current_waits FROM pg_wait_sampling_get_current(pg_backend_pid());
SELECT count(*) AS history_samples FROM pg_wait_sampling_history;
SELECT count(*) AS profile_rows FROM pg_wait_sampling_profile;
DROP EXTENSION pg_wait_sampling;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'pg_wait_sampling SQL smoke failed' }
    Write-Host "PASS: pg_wait_sampling PG$PostgreSqlMajor functional smoke test"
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
