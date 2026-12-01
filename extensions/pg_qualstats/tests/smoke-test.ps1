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

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne $expectedVersion) {
    throw "Untrusted pg_qualstats version for functional test: $expectedVersion"
}

$bin = Join-Path $PgRoot "bin"
$pgVersion = (& (Join-Path $bin "pg_config.exe") --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

# The legacy shared PGPORT 55432 falls inside the default Windows dynamic
# TCP port range (49152-65535) and may be excluded on hosted CI images.
# Select a deterministic port outside that range for this isolated smoke
# cluster only; keep the PostgreSQL version, DLL and SQL validation unchanged.
if ($PgPort -ge 49152 -and $PgPort -le 65535) {
    Write-Host "Using smoke-test-only port 15432 instead of dynamic-range port $PgPort."
    $PgPort = 15432
}

$initdb = Join-Path $bin "initdb.exe"
$pgCtl = Join-Path $bin "pg_ctl.exe"
$pgIsReady = Join-Path $bin "pg_isready.exe"
$psql = Join-Path $bin "psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workDir = Join-Path $tempRoot ("pg_qualstats-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $workDir "data"
$logFile = Join-Path $workDir "server.log"
$setupSql = Join-Path $workDir "setup.sql"
$started = $false

New-Item -Path $workDir -ItemType Directory -Force | Out-Null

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

try {
    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_qualstats -c pg_qualstats.sample_rate=1"
    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL with pg_qualstats preloaded."
    }
    $started = $true

    Wait-Postgres

    $sqlBody = @'
CREATE EXTENSION pg_qualstats;
DO $$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'pg_qualstats') IS DISTINCT FROM '@@EXPECTED_PG_QUALSTATS_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pg_qualstats extension version';
    END IF;
END $$;
SELECT pg_qualstats_reset();

CREATE TABLE public.pgextwin_pgqs_probe (
    id integer PRIMARY KEY,
    payload integer NOT NULL
);

INSERT INTO public.pgextwin_pgqs_probe
SELECT g, g % 10
FROM generate_series(1, 1000) AS g;

SELECT count(*) FROM public.pgextwin_pgqs_probe WHERE payload = 3;
SELECT count(*) FROM public.pgextwin_pgqs_probe WHERE payload = 7;
SELECT count(*) FROM public.pgextwin_pgqs_probe WHERE id > 900;
'@
    $sqlBody.Replace('@@EXPECTED_PG_QUALSTATS_VERSION@@', $expectedVersion) |
        Set-Content -LiteralPath $setupSql -Encoding utf8

    & $psql -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $setupSql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_qualstats functional SQL failed."
    }

    $qualOutput = @(& $psql -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT count(*) FROM pg_qualstats WHERE lrelid = 'public.pgextwin_pgqs_probe'::regclass;")
    if ($LASTEXITCODE -ne 0) {
        throw "pg_qualstats validation query failed."
    }
    $qualCount = (($qualOutput | Select-Object -Last 1) -as [string]).Trim()
    if ([int]$qualCount -lt 1) {
        throw "pg_qualstats did not collect predicates for the probe table."
    }

    $payloadOutput = @(& $psql -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT count(*) FROM pg_qualstats WHERE lrelid = 'public.pgextwin_pgqs_probe'::regclass AND lattnum = 2;")
    if ($LASTEXITCODE -ne 0) {
        throw "pg_qualstats payload validation query failed."
    }
    $payloadCount = (($payloadOutput | Select-Object -Last 1) -as [string]).Trim()
    if ([int]$payloadCount -lt 1) {
        throw "pg_qualstats did not collect the payload predicate."
    }

    $prettyOutput = @(& $psql -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atqc "SELECT count(*) FROM pg_qualstats_pretty WHERE left_table::oid = 'public.pgextwin_pgqs_probe'::regclass::oid;")
    if ($LASTEXITCODE -ne 0) {
        throw "pg_qualstats_pretty validation query failed."
    }
    $prettyCount = (($prettyOutput | Select-Object -Last 1) -as [string]).Trim()
    if ([int]$prettyCount -lt 1) {
        throw "pg_qualstats_pretty did not expose the collected predicate."
    }

    & $psql -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP TABLE public.pgextwin_pgqs_probe; DROP EXTENSION pg_qualstats;"
    if ($LASTEXITCODE -ne 0) {
        throw "pg_qualstats smoke-test cleanup failed."
    }

    Write-Host "PASS: PG$PostgreSqlMajor CREATE EXTENSION, predicate collection (qual=$qualCount, payload=$payloadCount, pretty=$prettyCount), and cleanup"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        try { & $pgCtl -D $dataDir -m fast stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path -LiteralPath $workDir) {
        try { Remove-Item -LiteralPath $workDir -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
