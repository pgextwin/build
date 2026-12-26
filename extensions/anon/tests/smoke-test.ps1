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
    throw 'Untrusted anon SQL version for functional test'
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

$temp = [IO.Path]::GetTempPath()
$root = Join-Path $temp ('anon-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$setupSqlFile = Join-Path $root 'setup.sql'
$dynSqlFile = Join-Path $root 'dynamic_check.sql'
$cleanupSqlFile = Join-Path $root 'cleanup.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    Add-Content -Path (Join-Path $data 'postgresql.conf') -Value @(
        "shared_preload_libraries = 'anon'"
    ) -Encoding ascii

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'Preload startup failed' }
    $started = $true
    Wait-PgReady -BinDir $bin -Port $PgPort

    $setupBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION anon;
ALTER DATABASE postgres SET anon.transparent_dynamic_masking TO true;

DO $anon_check$
DECLARE
    ext_ver text;
    fake_name text;
    dummy_name text;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'anon';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong anon extension version: %', ext_ver;
    END IF;

    PERFORM anon.init();

    fake_name := anon.fake_first_name();
    IF fake_name IS NULL OR length(fake_name) = 0 THEN
        RAISE EXCEPTION 'anon.fake_first_name() returned empty';
    END IF;

    dummy_name := anon.dummy_first_name();
    IF dummy_name IS NULL OR length(dummy_name) = 0 THEN
        RAISE EXCEPTION 'anon.dummy_first_name() returned empty';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'anon' AND p.proname = 'array_remove_regex'
    ) THEN
        RAISE EXCEPTION 'anon.array_remove_regex() missing from anon schema';
    END IF;
END
$anon_check$;

CREATE TABLE public.smoke_people (
    id integer PRIMARY KEY,
    full_name text NOT NULL
);
INSERT INTO public.smoke_people VALUES (1, 'Alice Original');

SECURITY LABEL FOR anon ON COLUMN public.smoke_people.full_name
    IS 'MASKED WITH VALUE ''CONFIDENTIAL''';

SET anon.nosuperuser = off;
SELECT anon.anonymize_table('public.smoke_people');

DO $static_check$
DECLARE
    masked_val text;
BEGIN
    SELECT full_name INTO masked_val FROM public.smoke_people WHERE id = 1;
    IF masked_val IS DISTINCT FROM 'CONFIDENTIAL' THEN
        RAISE EXCEPTION 'Static masking failed, got: %', masked_val;
    END IF;
END
$static_check$;

CREATE TABLE public.smoke_dynamic (
    id integer PRIMARY KEY,
    full_name text NOT NULL
);
INSERT INTO public.smoke_dynamic VALUES (1, 'Bob Secret');

SECURITY LABEL FOR anon ON COLUMN public.smoke_dynamic.full_name
    IS 'MASKED WITH VALUE ''REDACTED''';

CREATE ROLE smoke_masked LOGIN;
SECURITY LABEL FOR anon ON ROLE smoke_masked IS 'MASKED';
GRANT pg_read_all_data TO smoke_masked;
'@
    $setupBody = $setupBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion)
    Set-Content -LiteralPath $setupSqlFile -Value $setupBody -Encoding utf8NoBOM

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $setupSqlFile
    if ($LASTEXITCODE -ne 0) { throw 'anon smoke test setup and static masking failed' }

    $dynBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

DO $dynamic_check$
DECLARE
    seen_val text;
BEGIN
    SELECT full_name INTO seen_val FROM public.smoke_dynamic WHERE id = 1;
    IF seen_val IS DISTINCT FROM 'REDACTED' THEN
        RAISE EXCEPTION 'Transparent dynamic masking failed for masked role, got: %', seen_val;
    END IF;
END
$dynamic_check$;
'@
    Set-Content -LiteralPath $dynSqlFile -Value $dynBody -Encoding utf8NoBOM

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U smoke_masked -d postgres -v ON_ERROR_STOP=1 -f $dynSqlFile
    if ($LASTEXITCODE -ne 0) { throw 'anon smoke test transparent dynamic masking failed' }

    $cleanupBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

DO $unmasked_check$
DECLARE
    orig_val text;
BEGIN
    SELECT full_name INTO orig_val FROM public.smoke_dynamic WHERE id = 1;
    IF orig_val IS DISTINCT FROM 'Bob Secret' THEN
        RAISE EXCEPTION 'Unmasked superuser saw unexpected value: %', orig_val;
    END IF;
END
$unmasked_check$;

DROP TABLE public.smoke_dynamic;
DROP TABLE public.smoke_people;
REVOKE pg_read_all_data FROM smoke_masked;
DROP ROLE smoke_masked;
ALTER DATABASE postgres RESET anon.transparent_dynamic_masking;
DROP EXTENSION anon;

DO $reinstall_check$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'anon') THEN
        RAISE EXCEPTION 'anon extension still present after DROP EXTENSION';
    END IF;
END
$reinstall_check$;

-- Verify clean reinstall + static masking + drop cycle
CREATE EXTENSION anon;
CREATE TABLE public.smoke_reinstall (id integer PRIMARY KEY, label text NOT NULL);
INSERT INTO public.smoke_reinstall VALUES (1, 'Secret Value');
SECURITY LABEL FOR anon ON COLUMN public.smoke_reinstall.label IS 'MASKED WITH VALUE ''MASKED_AGAIN''';
SET anon.nosuperuser = off;
SELECT anon.anonymize_table('public.smoke_reinstall');
DO $reinstall_mask_check$
DECLARE
    v text;
BEGIN
    SELECT label INTO v FROM public.smoke_reinstall WHERE id = 1;
    IF v IS DISTINCT FROM 'MASKED_AGAIN' THEN
        RAISE EXCEPTION 'Reinstall static masking failed, got: %', v;
    END IF;
END
$reinstall_mask_check$;
DROP TABLE public.smoke_reinstall;
DROP EXTENSION anon;
'@
    Set-Content -LiteralPath $cleanupSqlFile -Value $cleanupBody -Encoding utf8NoBOM

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $cleanupSqlFile
    if ($LASTEXITCODE -ne 0) { throw 'anon smoke test cleanup failed' }
} finally {
    if ($started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
