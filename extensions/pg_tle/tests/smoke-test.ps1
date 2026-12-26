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
    throw 'Untrusted pg_tle SQL version for functional test'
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
$root = Join-Path $temp ('pg_tle-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$verifySqlFile = Join-Path $root 'verify.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    Add-Content -Path (Join-Path $data 'postgresql.conf') -Value @(
        "shared_preload_libraries = 'pg_tle'"
    ) -Encoding ascii

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'Preload startup failed' }
    $started = $true
    Wait-PgReady -BinDir $bin -Port $PgPort

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION pg_tle;

DO $tle$
DECLARE
    ext_ver text;
    ext_schema text;
    avail_cnt integer;
    ver_cnt integer;
    res text;
BEGIN
    SELECT e.extversion, n.nspname
      INTO ext_ver, ext_schema
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pg_tle';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pg_tle extension version: %', ext_ver;
    END IF;
    IF ext_schema IS DISTINCT FROM 'pgtle' THEN
        RAISE EXCEPTION 'Wrong pg_tle extension schema: %', ext_schema;
    END IF;

    -- Verify registered pg_tle GUCs are present
    IF current_setting('pgtle.enable_password_check') IS DISTINCT FROM 'off' THEN
        RAISE EXCEPTION 'Unexpected pgtle.enable_password_check: %', current_setting('pgtle.enable_password_check');
    END IF;
    IF current_setting('pgtle.enable_clientauth') IS DISTINCT FROM 'off' THEN
        RAISE EXCEPTION 'Unexpected pgtle.enable_clientauth: %', current_setting('pgtle.enable_clientauth');
    END IF;
    IF current_setting('pgtle.clientauth_db_name') IS DISTINCT FROM 'postgres' THEN
        RAISE EXCEPTION 'Unexpected pgtle.clientauth_db_name: %', current_setting('pgtle.clientauth_db_name');
    END IF;

    -- Install a TLE extension (1.0) and an update path (1.0 -> 1.1)
    PERFORM pgtle.install_extension(
        'pgextwin_smoke_tle',
        '1.0',
        'pgextwin smoke test TLE',
        $_tle_sql_$
            CREATE FUNCTION pgextwin_smoke_greet(name text) RETURNS text
            LANGUAGE sql IMMUTABLE STRICT
            AS $$ SELECT 'hello ' || name $$;
        $_tle_sql_$
    );

    PERFORM pgtle.install_update_path(
        'pgextwin_smoke_tle',
        '1.0',
        '1.1',
        $_tle_upd_$
            CREATE OR REPLACE FUNCTION pgextwin_smoke_greet(name text) RETURNS text
            LANGUAGE sql IMMUTABLE STRICT
            AS $$ SELECT 'hello v1.1 ' || name $$;
        $_tle_upd_$
    );

    SELECT count(*) INTO avail_cnt
      FROM pgtle.available_extensions()
     WHERE name = 'pgextwin_smoke_tle' AND default_version = '1.0';
    IF avail_cnt <> 1 THEN
        RAISE EXCEPTION 'pgextwin_smoke_tle missing from pgtle.available_extensions()';
    END IF;

    SELECT count(*) INTO ver_cnt
      FROM pgtle.available_extension_versions()
     WHERE name = 'pgextwin_smoke_tle';
    IF ver_cnt < 2 THEN
        RAISE EXCEPTION 'Expected at least 2 versions in pgtle.available_extension_versions(), got %', ver_cnt;
    END IF;
END $tle$;

CREATE EXTENSION pgextwin_smoke_tle VERSION '1.0';

DO $tle_run$
DECLARE
    res text;
BEGIN
    SELECT pgextwin_smoke_greet('windows') INTO res;
    IF res IS DISTINCT FROM 'hello windows' THEN
        RAISE EXCEPTION 'Unexpected TLE 1.0 result: %', res;
    END IF;
END $tle_run$;

ALTER EXTENSION pgextwin_smoke_tle UPDATE TO '1.1';

DO $tle_upd$
DECLARE
    res text;
BEGIN
    SELECT pgextwin_smoke_greet('windows') INTO res;
    IF res IS DISTINCT FROM 'hello v1.1 windows' THEN
        RAISE EXCEPTION 'Unexpected TLE 1.1 result: %', res;
    END IF;
END $tle_upd$;

DROP EXTENSION pgextwin_smoke_tle;
SELECT pgtle.uninstall_extension('pgextwin_smoke_tle');

-- Verify custom base type support (datatype.c)
SELECT pgtle.create_shell_type('public', 'pgextwin_smoke_type');

CREATE FUNCTION public.pgextwin_smoke_type_in(input text) RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT
AS $$ SELECT convert_to(input, 'UTF8') $$;

CREATE FUNCTION public.pgextwin_smoke_type_out(input bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT
AS $$ SELECT convert_from(input, 'UTF8') $$;

SELECT pgtle.create_base_type(
    'public',
    'pgextwin_smoke_type',
    'public.pgextwin_smoke_type_in(text)'::regprocedure,
    'public.pgextwin_smoke_type_out(bytea)'::regprocedure,
    -1
);

DO $tle_type$
DECLARE
    val text;
BEGIN
    SELECT ('pg_tle_ok'::public.pgextwin_smoke_type)::text INTO val;
    IF val IS DISTINCT FROM 'pg_tle_ok' THEN
        RAISE EXCEPTION 'Unexpected custom base type roundtrip: %', val;
    END IF;
END $tle_type$;

DROP TYPE public.pgextwin_smoke_type CASCADE;
DROP FUNCTION public.pgextwin_smoke_type_in(text);
DROP FUNCTION public.pgextwin_smoke_type_out(bytea);

DROP EXTENSION pg_tle;
'@
    $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $verifySqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) { throw 'pg_tle functional verification SQL failed' }

    Write-Host "PASS: pg_tle PG$PostgreSqlMajor functional smoke test"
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
