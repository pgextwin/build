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
    throw 'Untrusted powa SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('powa-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$setupSqlFile = Join-Path $root 'setup.sql'
$snapshotSqlFile = Join-Path $root 'snapshot.sql'
$verifySqlFile = Join-Path $root 'verify.sql'
$cleanupSqlFile = Join-Path $root 'cleanup.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    # Configure powa.frequency=-1 in postgresql.conf (not -c command line) so ALTER SYSTEM + pg_reload_conf() can override it.
    Add-Content -Path (Join-Path $data 'postgresql.conf') -Value @(
        "shared_preload_libraries = 'pg_stat_statements,powa'"
        "powa.frequency = -1"
    ) -Encoding ascii

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'Preload startup failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE powa;"
    if ($LASTEXITCODE -ne 0) { throw 'Failed to create powa database' }

    $setupBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
CREATE EXTENSION powa CASCADE;
DO $$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'powa') IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong powa extension version';
    END IF;
    IF current_setting('powa.database') IS DISTINCT FROM 'powa' THEN
        RAISE EXCEPTION 'Unexpected powa.database GUC: %', current_setting('powa.database');
    END IF;
END $$;
ALTER SYSTEM SET powa.frequency = 60000;
SELECT pg_reload_conf();
'@
    $setupBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $setupSqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d powa -v ON_ERROR_STOP=1 -f $setupSqlFile
    if ($LASTEXITCODE -ne 0) { throw 'powa setup SQL failed' }

    # Wait briefly for the PoWA background worker to connect and initialize.
    $workerConnected = $false
    for ($i = 0; $i -lt 20; $i++) {
        $workerCount = (& (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d powa -Atc "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'PoWA - collector';").Trim()
        if ($LASTEXITCODE -eq 0 -and [int]$workerCount -ge 1) {
            $workerConnected = $true
            break
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $workerConnected) {
        throw 'PoWA background worker did not connect within timeout'
    }

    # Pause the background worker now that connection is verified so no new
    # scheduled snapshots race with the explicit snapshot or cleanup.
    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d powa -v ON_ERROR_STOP=1 -c "ALTER SYSTEM SET powa.frequency = -1;" -c "SELECT pg_reload_conf();"
    if ($LASTEXITCODE -ne 0) { throw 'Failed to pause PoWA background worker' }

    $snapshotBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
SELECT powa_take_snapshot();
'@
    $snapshotBody | Set-Content -Path $snapshotSqlFile -Encoding utf8

    # An initial background snapshot may already be in flight when the worker connects,
    # holding the powa_snapshot_metas row lock. Retry boundedly on that specific lock race.
    $snapshotTaken = $false
    $maxSnapshotAttempts = 10
    for ($attempt = 1; $attempt -le $maxSnapshotAttempts; $attempt++) {
        $prevErrorAction = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $snapshotOutput = @(& (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d powa -v ON_ERROR_STOP=1 -f $snapshotSqlFile 2>&1)
            $snapshotExitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $prevErrorAction
        }

        if ($snapshotExitCode -eq 0) {
            $snapshotOutput | ForEach-Object { Write-Host $_ }
            $snapshotTaken = $true
            break
        }

        $snapshotText = ($snapshotOutput | Out-String)
        if ($snapshotText -match 'Could not lock the powa_snapshot_metas record' -and $attempt -lt $maxSnapshotAttempts) {
            $delaySeconds = [Math]::Min($attempt, 3)
            Write-Host "PoWA concurrent snapshot lock detected (attempt $attempt/$maxSnapshotAttempts); retrying in ${delaySeconds}s..."
            Start-Sleep -Seconds $delaySeconds
            continue
        }

        $snapshotOutput | ForEach-Object { Write-Host $_ }
        throw "powa_take_snapshot() failed (exit code $snapshotExitCode)"
    }
    if (-not $snapshotTaken) {
        throw "powa_take_snapshot() did not succeed after $maxSnapshotAttempts attempts"
    }

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
DO $$
DECLARE
    fn_count integer;
    srv_count integer;
BEGIN
    SELECT count(*) INTO fn_count FROM powa_functions;
    IF fn_count <= 0 THEN
        RAISE EXCEPTION 'Expected powa_functions to be populated, got %', fn_count;
    END IF;
    SELECT count(*) INTO srv_count FROM powa_servers WHERE id = 0;
    IF srv_count <> 1 THEN
        RAISE EXCEPTION 'Expected local server id=0 in powa_servers, got %', srv_count;
    END IF;
END $$;
SELECT count(*) AS func_stat_rows FROM powa_stat_user_functions((SELECT oid FROM pg_database WHERE datname = current_database()));
SELECT count(*) AS rel_stat_rows FROM powa_stat_all_rel((SELECT oid FROM pg_database WHERE datname = current_database()));
'@
    $verifyBody | Set-Content -Path $verifySqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d powa -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) { throw 'powa functional verification SQL failed' }

    $cleanupBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
ALTER SYSTEM SET powa.frequency = -1;
SELECT pg_reload_conf();
DROP EXTENSION powa;
'@
    $cleanupBody | Set-Content -Path $cleanupSqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d powa -v ON_ERROR_STOP=1 -f $cleanupSqlFile
    if ($LASTEXITCODE -ne 0) { throw 'powa cleanup SQL failed' }

    Write-Host "PASS: powa PG$PostgreSqlMajor functional smoke test"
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
