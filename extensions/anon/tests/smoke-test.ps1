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
$verifySqlFile = Join-Path $root 'verify.sql'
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

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION anon;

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
END
$anon_check$;

CREATE TABLE public.smoke_people (
    id integer PRIMARY KEY,
    full_name text NOT NULL
);
INSERT INTO public.smoke_people VALUES (1, 'Alice Original');

SECURITY LABEL FOR anon ON COLUMN public.smoke_people.full_name
    IS 'MASKED WITH VALUE ''CONFIDENTIAL''';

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

DROP TABLE public.smoke_people;
DROP EXTENSION anon;
'@
    $verifyBody = $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion)
    Set-Content -LiteralPath $verifySqlFile -Value $verifyBody -Encoding utf8NoBOM

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) { throw 'anon smoke test SQL failed' }
} finally {
    if ($started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
