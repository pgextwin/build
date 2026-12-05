#Requires -Version 7.0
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
    throw "Unsupported PostgreSQL major for pg_hint_plan smoke test: $PostgreSqlMajor (expected 15-19)."
}

$bin = Join-Path $PgRoot "bin"
$initdb = Join-Path $bin "initdb.exe"
$pgCtl = Join-Path $bin "pg_ctl.exe"
$pgIsReady = Join-Path $bin "pg_isready.exe"
$psql = Join-Path $bin "psql.exe"
$pgConfig = Join-Path $bin "pg_config.exe"

$versionText = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $versionText -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '[.\s]')) {
    throw "Wrong PostgreSQL distribution for PG${PostgreSqlMajor}: $versionText"
}

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_hint_plan-pg$PostgreSqlMajor-smoke-" + [Guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $workDir "data"
$logFile = Join-Path $workDir "server.log"
$setupSql = Join-Path $workDir "setup.sql"
[void][IO.Directory]::CreateDirectory($workDir)

& $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
if ($LASTEXITCODE -ne 0) {
    throw "initdb failed."
}

function Show-PostgresLog {
    if (Test-Path -LiteralPath $logFile) {
        Write-Host "----- PostgreSQL log -----"
        Get-Content -LiteralPath $logFile -Tail 250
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

$passed = $false
try {
    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_hint_plan"

    & $pgCtl -D $dataDir -l $logFile -o $serverOptions -w start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL with pg_hint_plan preloaded."
    }

    Wait-Postgres

    @'
CREATE EXTENSION pg_hint_plan;
DROP TABLE IF EXISTS public.pgextwin_hint_probe;
CREATE TABLE public.pgextwin_hint_probe (
    id integer PRIMARY KEY,
    payload text NOT NULL
);
INSERT INTO public.pgextwin_hint_probe
SELECT g, repeat('x', 100)
FROM generate_series(1, 50000) AS g;
ANALYZE public.pgextwin_hint_probe;
'@ | Set-Content -LiteralPath $setupSql -Encoding utf8

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $setupSql
    if ($LASTEXITCODE -ne 0) {
        throw "pg_hint_plan setup failed."
    }

    $seqPlan = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "/*+ SeqScan(pgextwin_hint_probe) */ EXPLAIN (COSTS OFF) SELECT * FROM public.pgextwin_hint_probe WHERE id = 4242;") -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0) {
        throw "SeqScan hint EXPLAIN failed."
    }

    if ($seqPlan -notmatch 'Seq Scan on pgextwin_hint_probe') {
        Show-PostgresLog
        throw "SeqScan hint was not applied. Plan: $seqPlan"
    }

    $indexPlan = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "/*+ IndexScan(pgextwin_hint_probe pgextwin_hint_probe_pkey) */ EXPLAIN (COSTS OFF) SELECT * FROM public.pgextwin_hint_probe WHERE id = 4242;") -join [Environment]::NewLine
    if ($LASTEXITCODE -ne 0) {
        throw "IndexScan hint EXPLAIN failed."
    }

    if ($indexPlan -notmatch 'Index Scan using pgextwin_hint_probe_pkey on pgextwin_hint_probe') {
        Show-PostgresLog
        throw "IndexScan hint was not applied. Plan: $indexPlan"
    }

    if ($PostgreSqlMajor -le 16) {
        # PG15-16 pg_hint_plan calls PostgreSQL core JumbleQuery() and
        # EnableQueryId() when the hint-table path is enabled. Those symbols
        # are supplied by the exact-version PostgreSQL source object rebuilt
        # by adapter.ps1, so exercise that path explicitly.
        $hintTableProbe = (
            & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SET compute_query_id = on; SET pg_hint_plan.enable_hint_table = on; EXPLAIN (COSTS OFF) SELECT * FROM public.pgextwin_hint_probe WHERE id = 4242;"
        ) -join [Environment]::NewLine

        if ($LASTEXITCODE -ne 0) {
            Show-PostgresLog
            throw "pg_hint_plan hint-table compatibility path failed."
        }

        if ($hintTableProbe -notmatch 'Scan') {
            Show-PostgresLog
            throw "Hint-table compatibility path did not produce an execution plan. Output: $hintTableProbe"
        }
    }

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP TABLE public.pgextwin_hint_probe; DROP EXTENSION pg_hint_plan;"
    if ($LASTEXITCODE -ne 0) {
        throw "pg_hint_plan smoke-test cleanup failed."
    }

    $passed = $true
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid")) {
        & $pgCtl -D $dataDir -m fast -w stop
    }
    if ($passed -and (Test-Path -LiteralPath $workDir)) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "PASS: pg_hint_plan PG$PostgreSqlMajor functional smoke test"
