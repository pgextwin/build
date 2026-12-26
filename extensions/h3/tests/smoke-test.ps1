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
    throw 'Untrusted h3 SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('h3-smoke-' + [Guid]::NewGuid().ToString('N'))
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

    $sqlBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
CREATE EXTENSION h3;
DO $$
DECLARE
    cell h3index;
    parent_cell h3index;
    disk_count integer;
    dist bigint;
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'h3') IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong h3 extension version';
    END IF;
    IF h3_get_extension_version() IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'h3_get_extension_version() mismatch: %', h3_get_extension_version();
    END IF;

    cell := h3_latlng_to_cell(POINT(-144.52399108028, 49.7165031828995), 3);
    IF cell <> '831c02fffffffff'::h3index THEN
        RAISE EXCEPTION 'Unexpected h3_latlng_to_cell result: %', cell;
    END IF;
    IF NOT h3_is_valid_cell(cell) THEN
        RAISE EXCEPTION 'h3_is_valid_cell returned false for %', cell;
    END IF;
    IF h3_get_resolution(cell) <> 3 THEN
        RAISE EXCEPTION 'Unexpected resolution: %', h3_get_resolution(cell);
    END IF;

    parent_cell := h3_cell_to_parent(cell, 2);
    IF h3_get_resolution(parent_cell) <> 2 THEN
        RAISE EXCEPTION 'Unexpected parent resolution: %', h3_get_resolution(parent_cell);
    END IF;

    SELECT count(*) INTO disk_count FROM h3_grid_disk(cell, 1);
    IF disk_count <> 7 THEN
        RAISE EXCEPTION 'Expected 7 cells in k=1 hexagon disk, got %', disk_count;
    END IF;

    dist := h3_grid_distance(cell, '831c00fffffffff'::h3index);
    IF dist <> 1 THEN
        RAISE EXCEPTION 'Expected grid distance 1, got %', dist;
    END IF;
END $$;
SELECT
    h3_get_extension_version() AS ext_version,
    h3_latlng_to_cell(POINT(-144.52399108028, 49.7165031828995), 3) AS cell,
    h3_get_resolution('831c02fffffffff'::h3index) AS resolution;
DROP EXTENSION h3;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'h3 SQL smoke failed' }
    Write-Host "PASS: h3 PG$PostgreSqlMajor functional smoke test"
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
