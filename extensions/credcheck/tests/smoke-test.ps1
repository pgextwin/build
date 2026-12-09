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
    throw 'Untrusted credcheck SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('credcheck-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$verifySqlFile = Join-Path $root 'verify.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    Add-Content -Path (Join-Path $data 'postgresql.conf') -Value @(
        "shared_preload_libraries = 'credcheck'"
        "credcheck.lastlog = on"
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

    # Confirm the lastlog background worker is running.
    $workerStarted = $false
    for ($i = 0; $i -lt 20; $i++) {
        $workerCount = (& (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -Atc "SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'credcheck lastlog';").Trim()
        if ($LASTEXITCODE -eq 0 -and [int]$workerCount -ge 1) {
            $workerStarted = $true
            break
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $workerStarted) {
        throw 'credcheck lastlog background worker did not start within timeout'
    }

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION credcheck;

DO $cc$
DECLARE
    ext_ver text;
    hist_cnt integer;
    fail_cnt integer;
    banned_cnt integer;
    lastlog_cnt integer;
    rejected boolean;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'credcheck';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong credcheck extension version: %', ext_ver;
    END IF;

    IF current_setting('credcheck.lastlog') IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'Unexpected credcheck.lastlog GUC: %', current_setting('credcheck.lastlog');
    END IF;

    -- 1. Password policy check via pg_check_password() and CREATE USER
    PERFORM set_config('credcheck.password_min_length', '8', true);
    PERFORM set_config('credcheck.password_min_upper', '1', true);
    PERFORM set_config('credcheck.password_min_digit', '1', true);
    PERFORM set_config('credcheck.password_min_special', '1', true);

    IF NOT pg_check_password('cc_smoke_user', 'Valid#Pass1') THEN
        RAISE EXCEPTION 'pg_check_password rejected a valid password';
    END IF;

    rejected := false;
    BEGIN
        PERFORM pg_check_password('cc_smoke_user', 'weak');
    EXCEPTION WHEN OTHERS THEN
        rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'pg_check_password accepted a weak password';
    END IF;

    -- 2. Password history & reuse enforcement (Win32 file-mapped store)
    PERFORM pg_password_history_reset();
    PERFORM set_config('credcheck.password_reuse_history', '2', true);

    CREATE USER cc_smoke_user WITH PASSWORD 'First#Pass1';
    ALTER USER cc_smoke_user WITH PASSWORD 'Second#Pass2';

    SELECT count(*) INTO hist_cnt FROM pg_password_history WHERE rolename = 'cc_smoke_user';
    IF hist_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 password history rows for cc_smoke_user, got %', hist_cnt;
    END IF;

    rejected := false;
    BEGIN
        ALTER USER cc_smoke_user WITH PASSWORD 'First#Pass1';
    EXCEPTION WHEN OTHERS THEN
        rejected := true;
    END;
    IF NOT rejected THEN
        RAISE EXCEPTION 'Password reuse policy failed to reject reused password';
    END IF;

    -- 3. Auth failure tracking and ban state
    PERFORM pg_banned_role_reset();
    PERFORM set_config('credcheck.max_auth_failure', '2', true);

    IF credcheck_is_banned('cc_smoke_user') THEN
        RAISE EXCEPTION 'cc_smoke_user should not be banned initially';
    END IF;

    fail_cnt := credcheck_record_auth_failure('cc_smoke_user');
    IF fail_cnt <> 1 OR credcheck_is_banned('cc_smoke_user') THEN
        RAISE EXCEPTION 'Unexpected state after 1st auth failure: count=%', fail_cnt;
    END IF;

    fail_cnt := credcheck_record_auth_failure('cc_smoke_user');
    IF fail_cnt <> 2 OR NOT credcheck_is_banned('cc_smoke_user') THEN
        RAISE EXCEPTION 'Expected cc_smoke_user to be banned after 2nd auth failure: count=%', fail_cnt;
    END IF;

    SELECT count(*) INTO banned_cnt FROM pg_banned_role WHERE roleid = 'cc_smoke_user'::regrole;
    IF banned_cnt <> 1 THEN
        RAISE EXCEPTION 'Expected 1 row in pg_banned_role for cc_smoke_user, got %', banned_cnt;
    END IF;

    PERFORM pg_banned_role_reset('cc_smoke_user');
    IF credcheck_is_banned('cc_smoke_user') THEN
        RAISE EXCEPTION 'pg_banned_role_reset did not clear ban for cc_smoke_user';
    END IF;

    -- 4. lastlog view backed by Win32 file-mapped store
    SELECT count(*) INTO lastlog_cnt FROM pg_lastlog;
    IF lastlog_cnt < 1 THEN
        RAISE EXCEPTION 'Expected at least 1 row in pg_lastlog, got %', lastlog_cnt;
    END IF;

    DROP USER cc_smoke_user;
    PERFORM pg_password_history_reset();
END $cc$;

DROP EXTENSION credcheck;
'@
    $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $verifySqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) { throw 'credcheck functional verification SQL failed' }

    # Confirm the Win32 file-mapped backing files were created in PGDATA.
    if (-not (Test-Path -LiteralPath (Join-Path $data 'pg_password_history') -PathType Leaf)) {
        throw 'Expected pg_password_history file in PGDATA'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $data 'credcheck.lastlog') -PathType Leaf)) {
        throw 'Expected credcheck.lastlog file in PGDATA'
    }

    Write-Host "PASS: credcheck PG$PostgreSqlMajor functional smoke test"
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
