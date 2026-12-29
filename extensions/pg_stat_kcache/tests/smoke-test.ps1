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
    throw "Only PG15-19 are allowed (got $PostgreSqlMajor)."
}
if ($PgPort -lt 1024 -or $PgPort -ge 49152) { throw 'PGPORT outside the admitted static test range; no fallback' }

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw "Untrusted pg_stat_kcache version for functional test: $expectedVersion"
}

$bin = Join-Path $PgRoot "bin"
$pgVersion = (& (Join-Path $bin "pg_config.exe") --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}
foreach ($installed in @((Join-Path $PgRoot 'lib\pg_stat_kcache.dll'),
                         (Join-Path $PgRoot 'share\extension\pg_stat_kcache.control'),
                         (Join-Path $PgRoot "share\extension\pg_stat_kcache--$expectedVersion.sql"))) {
    if (-not (Test-Path -LiteralPath $installed -PathType Leaf)) {
        throw "Installed package file missing: $installed"
    }
}

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_stat_kcache-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $workDir "data"
$logFile = Join-Path $workDir "server.log"
$started = $false
New-Item -Path $workDir -ItemType Directory -Force | Out-Null

function Invoke-PsqlFile([string]$label, [string]$sql) {
    $sqlFile = Join-Path $workDir "$label.sql"
    [IO.File]::WriteAllText($sqlFile, $sql, [Text.UTF8Encoding]::new($false))
    $out = @(& (Join-Path $bin 'psql.exe') -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile 2>&1)
    $out | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw "psql $label failed with exit code $LASTEXITCODE" }
    return ($out -join [Environment]::NewLine)
}
function Start-TestServer {
    $opts = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_stat_statements,pg_stat_kcache -c pg_stat_kcache.track_planning=on -c compute_query_id=on -c max_parallel_workers_per_gather=0"
    if ($PostgreSqlMajor -ge 18) {
        # io_method=worker (PG18+ default) reads are done by AIO workers and
        # are not attributed to the query backend; probe with sync instead.
        $opts += " -c io_method=sync"
    }
    & (Join-Path $bin 'pg_ctl.exe') -D $dataDir -l $logFile -o $opts -w -t 60 start
    if ($LASTEXITCODE -ne 0) {
        Get-Content $logFile -Tail 200 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
        throw 'Failed to start PostgreSQL with pg_stat_kcache preloaded.'
    }
    $script:started = $true
}
function Stop-TestServer([string]$mode = 'fast') {
    if ($script:started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $dataDir -m $mode -t 60 -w stop
        $script:started = $false
    }
}

try {
    & (Join-Path $bin 'initdb.exe') -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed.' }

    Start-TestServer
    [void](Invoke-PsqlFile 'phase1' @"
CREATE EXTENSION pg_stat_statements;
CREATE EXTENSION pg_stat_kcache;
DO `$check`$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'pg_stat_kcache') IS DISTINCT FROM '$expectedVersion' THEN
        RAISE EXCEPTION 'pg_stat_kcache extversion mismatch';
    END IF;
END `$check`$;
CREATE TABLE kcache_io_probe AS
  SELECT i, repeat('x', 200) AS payload FROM generate_series(1, 20000) AS i;
CHECKPOINT;
"@)
    Stop-TestServer 'fast'

    # Restart so the scan cannot be served from shared_buffers.
    Start-TestServer
    $probeOut = Invoke-PsqlFile 'probe' @'
SELECT pg_stat_statements_reset();
SELECT pg_stat_kcache_reset();
SELECT count(*) AS kcache_read_probe, sum(length(payload)) AS payload_bytes
  FROM kcache_io_probe;
INSERT INTO kcache_io_probe
  SELECT 1000000 + i AS kcache_write_probe, repeat('y', 200) FROM generate_series(1, 5000) AS i;
SELECT CASE WHEN s.query LIKE '%kcache_write_probe%' THEN 'write'
            WHEN s.query LIKE '%kcache_read_probe%'  THEN 'read' END AS probe,
       k.plan_reads, k.plan_writes, k.exec_reads, k.exec_writes,
       k.exec_user_time, k.exec_system_time,
       k.exec_minflts, k.exec_majflts, k.exec_nvcsws
  FROM pg_stat_kcache() AS k
  JOIN pg_stat_statements AS s USING (queryid, dbid, userid)
 WHERE s.query LIKE '%kcache_write_probe%' OR s.query LIKE '%kcache_read_probe%'
 ORDER BY probe;
DO $check$
DECLARE w record; r record;
BEGIN
    SELECT k.* INTO w FROM pg_stat_kcache() AS k
      JOIN pg_stat_statements AS s USING (queryid, dbid, userid)
     WHERE s.query LIKE '%kcache_write_probe%';
    SELECT k.* INTO r FROM pg_stat_kcache() AS k
      JOIN pg_stat_statements AS s USING (queryid, dbid, userid)
     WHERE s.query LIKE '%kcache_read_probe%';
    IF w IS NULL OR r IS NULL THEN
        RAISE EXCEPTION 'probe rows missing: write=% read=%', w, r;
    END IF;
    IF w.exec_reads IS NULL OR w.exec_writes IS NULL
       OR r.exec_reads IS NULL OR r.exec_writes IS NULL
       OR w.plan_reads IS NULL OR w.plan_writes IS NULL
       OR r.plan_reads IS NULL OR r.plan_writes IS NULL THEN
        RAISE EXCEPTION 'I/O counters still NULL: write=% read=%', w, r;
    END IF;
    IF w.exec_writes <= 0 THEN
        RAISE EXCEPTION 'write probe exec_writes not positive: %', w.exec_writes;
    END IF;
    IF r.exec_reads <= 0 THEN
        RAISE EXCEPTION 'read probe exec_reads not positive: %', r.exec_reads;
    END IF;
    IF w.exec_minflts IS NOT NULL OR r.exec_minflts IS NOT NULL
       OR w.exec_majflts IS NOT NULL OR r.exec_majflts IS NOT NULL
       OR w.exec_nvcsws IS NOT NULL OR r.exec_nvcsws IS NOT NULL THEN
        RAISE EXCEPTION 'getrusage-only counters unexpectedly non-NULL on Windows';
    END IF;
    RAISE NOTICE 'KCACHE_WIN32_IO_PASS write_exec_writes=% read_exec_reads=% write_plan_reads=% read_plan_reads=%',
        w.exec_writes, r.exec_reads, w.plan_reads, r.plan_reads;
END
$check$;
'@
    if ($probeOut -notmatch 'KCACHE_WIN32_IO_PASS') { throw 'KCACHE_WIN32_IO_PASS marker missing.' }
    Stop-TestServer 'fast'
    Write-Host "pg_stat_kcache $expectedVersion smoke PASS on PostgreSQL $PostgreSqlMajor"
} finally {
    Stop-TestServer 'immediate'
}
