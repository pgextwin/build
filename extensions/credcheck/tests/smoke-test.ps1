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

function Wait-PgReady {
    param([string]$BinDir, [int]$Port)
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $BinDir 'pg_isready.exe') -h 127.0.0.1 -p $Port -q
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    throw 'Temporary PostgreSQL never became ready'
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('credcheck-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$verifySqlFile = Join-Path $root 'verify.sql'
$restartSqlFile = Join-Path $root 'verify-after-restart.sql'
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
    Wait-PgReady -BinDir $bin -Port $PgPort

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION credcheck;

DO $cc$
DECLARE
    ext_ver text;
    rejected boolean;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'credcheck';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong credcheck extension version: %', ext_ver;
    END IF;

    IF current_setting('credcheck.lastlog') IS DISTINCT FROM 'on' THEN
        RAISE EXCEPTION 'Unexpected credcheck.lastlog GUC: %', current_setting('credcheck.lastlog');
    END IF;

    -- 0. v6.1 new GUCs are registered by the preloaded library
    IF current_setting('credcheck.login_denied_days', true) IS NULL
       OR current_setting('credcheck.login_denied_hours', true) IS NULL
       OR current_setting('credcheck.whitelist_login_time', true) IS NULL
       OR current_setting('credcheck.whitelist_password_valid', true) IS NULL THEN
        RAISE EXCEPTION 'Missing v6.1 credcheck GUC (login time restrictions / whitelist_password_valid)';
    END IF;

    -- 1. Password policy check via pg_check_password()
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
END $cc$;

-- 2. Password history & reuse enforcement (Win32 file-mapped store).
-- v6.1 makes the history transactional: pg_password_history only shows
-- committed changes, so CREATE/ALTER USER run as top-level statements
-- (autocommit) instead of inside one DO block.
SELECT pg_password_history_reset();
SET credcheck.password_reuse_history = 2;
CREATE USER cc_smoke_user WITH PASSWORD 'First#Pass1';
ALTER USER cc_smoke_user WITH PASSWORD 'Second#Pass2';

DO $cc_hist$
DECLARE
    hist_cnt integer;
    rejected boolean;
BEGIN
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
END $cc_hist$;
RESET credcheck.password_reuse_history;

DO $cc_rest$
DECLARE
    fail_cnt integer;
    banned_cnt integer;
    boot_cnt integer;
BEGIN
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

    -- 4. lastlog boot marker backed by Win32 file-mapped store
    SELECT count(*) INTO boot_cnt FROM pg_lastlog WHERE type = 'boot';
    IF boot_cnt < 1 THEN
        RAISE EXCEPTION 'Expected at least 1 boot row in pg_lastlog, got %', boot_cnt;
    END IF;
END $cc_rest$;
'@
    $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $verifySqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) { throw 'credcheck functional verification SQL failed' }

    # Clean restart to verify both:
    # (a) lastlog_bgworker_main ran and wrote a 'shutdown' marker via lastlog_bgworker_shutdown, and
    # (b) Win32 file-mapped password history persisted across restart.
    & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop
    if ($LASTEXITCODE -ne 0) { throw 'Clean stop for restart verification failed' }
    $started = $false

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'Restart after clean stop failed' }
    $started = $true
    Wait-PgReady -BinDir $bin -Port $PgPort

    $restartBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

DO $cc_restart$
DECLARE
    hist_cnt integer;
    shutdown_cnt integer;
    boot_cnt integer;
BEGIN
    SELECT count(*) INTO hist_cnt FROM pg_password_history WHERE rolename = 'cc_smoke_user';
    IF hist_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 persisted password history rows after restart, got %', hist_cnt;
    END IF;

    SELECT count(*) INTO shutdown_cnt FROM pg_lastlog WHERE type = 'shutdown';
    IF shutdown_cnt < 1 THEN
        RAISE EXCEPTION 'Expected at least 1 shutdown marker from lastlog bgworker, got %', shutdown_cnt;
    END IF;

    SELECT count(*) INTO boot_cnt FROM pg_lastlog WHERE type = 'boot';
    IF boot_cnt < 2 THEN
        RAISE EXCEPTION 'Expected at least 2 boot markers after restart, got %', boot_cnt;
    END IF;

    DROP USER cc_smoke_user;
    PERFORM pg_password_history_reset();
END $cc_restart$;

DROP EXTENSION credcheck;
'@
    $restartBody | Set-Content -Path $restartSqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $restartSqlFile
    if ($LASTEXITCODE -ne 0) { throw 'credcheck post-restart persistence verification SQL failed' }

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
