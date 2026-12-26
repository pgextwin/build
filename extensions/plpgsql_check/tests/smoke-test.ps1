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
    throw 'Untrusted plpgsql_check SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('plpgsql-check-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
New-Item -Path $root -ItemType Directory -Force | Out-Null

$pgCtl = Join-Path $bin 'pg_ctl.exe'
$psql = Join-Path $bin 'psql.exe'
$psqlArgs = @(
    '-h', '127.0.0.1',
    '-p', $PgPort,
    '-U', 'postgres',
    '-d', 'postgres',
    '-X',
    '-v', 'ON_ERROR_STOP=1',
    '-c', 'SET statement_timeout = 30000'
)
$serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=plpgsql_check"

$startAttempted = $false
$passed = $false
try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw 'initdb failed'
    }

    $startAttempted = $true
    & $pgCtl -D $data -l $log -o $serverOptions -w start
    if ($LASTEXITCODE -ne 0) {
        throw 'Server startup failed'
    }

    $sql = @"
CREATE EXTENSION plpgsql_check;
DO `$`$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'plpgsql_check')
        IS DISTINCT FROM '$expectedSqlVersion' THEN
        RAISE EXCEPTION 'Expected plpgsql_check SQL version $expectedSqlVersion';
    END IF;
END
`$`$;

CREATE FUNCTION plpgsql_check_smoke_fn() RETURNS integer LANGUAGE plpgsql AS `$`$
BEGIN
    RETURN 42;
END
`$`$;

DO `$`$
BEGIN
    IF EXISTS (
        SELECT FROM plpgsql_check_function_tb('plpgsql_check_smoke_fn()'::regprocedure)
        WHERE level = 'error'
    ) THEN
        RAISE EXCEPTION 'plpgsql_check reported error-level diagnostics for a valid function';
    END IF;
END
`$`$;

SELECT plpgsql_check_smoke_fn();

DO `$`$
DECLARE
    raised_errors_type text;
BEGIN
    SELECT pg_typeof(raised_errors)::text
    INTO raised_errors_type
    FROM plpgsql_profiler_function_tb('plpgsql_check_smoke_fn()'::regprocedure)
    LIMIT 1;

    IF raised_errors_type IS DISTINCT FROM 'bigint[]' THEN
        RAISE EXCEPTION 'Expected profiler raised_errors type bigint[], got %', raised_errors_type;
    END IF;
END
`$`$;

DROP FUNCTION plpgsql_check_smoke_fn();
DROP EXTENSION plpgsql_check;
"@
    $sql | & $psql @psqlArgs -f -
    if ($LASTEXITCODE -ne 0) {
        throw 'plpgsql_check smoke failed'
    }

    $passed = $true
} finally {
    try {
        if ($startAttempted -and (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
            & $pgCtl -D $data -m immediate -w stop
            if ($LASTEXITCODE -ne 0 -and $passed) {
                $passed = $false
                throw 'Could not stop the smoke test server'
            }
        }
    } finally {
        if (-not $passed -and (Test-Path -LiteralPath $log)) {
            Get-Content -LiteralPath $log -Tail 80
        }
        if ($passed -and (Test-Path -LiteralPath $root)) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "PASS: plpgsql_check PG$PostgreSqlMajor functional smoke test"
