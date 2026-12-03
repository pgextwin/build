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

# Windows dynamic TCP port range (49152-65535) can collide with the
# ephemeral range; fall back to the fixed test port in that case.
if ($PgPort -ge 49152 -and $PgPort -le 65535) { $PgPort = 15432 }

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw 'Only PG15-18 are allowed'
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\extension.json') -Raw | ConvertFrom-Json
$sqlVersion = [string]$config.packaging.sqlVersion
if ($sqlVersion -cne '1.2') {
    throw "Unexpected pg_variables sqlVersion: $sqlVersion"
}
if ($PostgreSqlMajor -notin @($config.postgresql.majors)) {
    throw "PostgreSQL major $PostgreSqlMajor is not in extension.json postgresql.majors"
}

$bin = Join-Path $PgRoot 'bin'
$pgVersion = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pg_variables-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$started = $false
$holderJob = $null
New-Item -Path $root -ItemType Directory -Force | Out-Null

$featureSqlPath = Join-Path $root 'test-feature.sql'
$featureSql = @'
\set ON_ERROR_STOP on

-- Non-transactional variables survive ROLLBACK (session scope).
SELECT pgv_set('pgextwin_session', 'value', 101);
DO $$
DECLARE
    v int;
BEGIN
    SELECT pgv_get('pgextwin_session', 'value', 0) INTO v;
    IF v <> 101 THEN
        RAISE EXCEPTION 'value mismatch: expected 101, got %', v;
    END IF;
END
$$;
BEGIN;
SELECT pgv_set('pgextwin_session', 'value', 202);
ROLLBACK;
DO $$
DECLARE
    v int;
BEGIN
    SELECT pgv_get('pgextwin_session', 'value', 0) INTO v;
    IF v <> 202 THEN
        RAISE EXCEPTION 'value mismatch after ROLLBACK: expected 202, got %', v;
    END IF;
END
$$;

-- Transactional variables follow transaction / savepoint rollback.
SELECT pgv_set('pgextwin_session', 'tx_value', 101, true);
BEGIN;
SAVEPOINT sp;
SELECT pgv_set('pgextwin_session', 'tx_value', 102, true);
ROLLBACK TO SAVEPOINT sp;
COMMIT;
DO $$
DECLARE
    v int;
BEGIN
    SELECT pgv_get('pgextwin_session', 'tx_value', 0) INTO v;
    IF v <> 101 THEN
        RAISE EXCEPTION 'tx_value mismatch: expected 101, got %', v;
    END IF;
END
$$;
'@
[IO.File]::WriteAllText($featureSqlPath, $featureSql, [Text.UTF8Encoding]::new($false))

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" start
    if ($LASTEXITCODE -ne 0) { throw 'Server startup failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION pg_variables;'
    if ($LASTEXITCODE -ne 0) { throw 'CREATE EXTENSION pg_variables failed' }

    $extVersion = (& (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -t -A -v ON_ERROR_STOP=1 -c "SELECT extversion FROM pg_extension WHERE extname = 'pg_variables'").Trim()
    if ($LASTEXITCODE -ne 0 -or $extVersion -cne $sqlVersion) {
        throw "Unexpected pg_variables extversion: $extVersion (expected $sqlVersion)"
    }

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 -f $featureSqlPath
    if ($LASTEXITCODE -ne 0) { throw 'pg_variables feature SQL failed' }

    # Session isolation: a second backend must not see another session's
    # non-transactional variables. The holder backend sets a variable and
    # then sleeps, keeping its session (and the variable) alive.
    $holderJob = Start-Job -ScriptBlock {
        param($BinPath, $Port)
        & (Join-Path $BinPath 'psql.exe') -h 127.0.0.1 -p $Port -U postgres -d postgres -X -v ON_ERROR_STOP=1 `
            -c "SET application_name = 'pgextwin_pg_variables_hold'" `
            -c "SELECT pgv_set('pgextwin_session', 'session_hold', 4242)" `
            -c 'SELECT pg_sleep(20)'
        if ($LASTEXITCODE -ne 0) { throw 'Session-hold writer failed' }
    } -ArgumentList $bin, $PgPort

    $writerSeen = $false
    for ($i = 0; $i -lt 30; $i++) {
        $count = (& (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -t -A -v ON_ERROR_STOP=1 `
            -c "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pgextwin_pg_variables_hold' AND state = 'active'").Trim()
        if ($LASTEXITCODE -ne 0) { throw 'pg_stat_activity query failed' }
        if ([int]$count -ge 1) { $writerSeen = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $writerSeen) { throw 'Session-hold writer did not appear in pg_stat_activity' }

    $isolated = (& (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -t -A -v ON_ERROR_STOP=1 `
        -c "SELECT count(*) FROM pgv_list() WHERE package = 'pgextwin_session' AND name = 'session_hold'").Trim()
    if ($LASTEXITCODE -ne 0 -or [int]$isolated -ne 0) {
        throw "Session isolation failed: second backend saw session_hold ($isolated rows)"
    }

    Wait-Job $holderJob -Timeout 30 | Out-Null
    Receive-Job $holderJob -ErrorAction Stop | Out-Null
    Remove-Job $holderJob -Force
    $holderJob = $null

    Write-Host "PASS: pg_variables PG$PostgreSqlMajor functional smoke test"
}
catch {
    if (Test-Path -LiteralPath $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content -LiteralPath $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($holderJob) {
        try {
            Stop-Job $holderJob -ErrorAction SilentlyContinue | Out-Null
            Remove-Job $holderJob -Force -ErrorAction SilentlyContinue
        }
        catch { Write-Warning "Failed to clean up session-hold job: $_" }
    }
    if ($started -or (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path -LiteralPath $root) {
        try { Remove-Item -LiteralPath $root -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
