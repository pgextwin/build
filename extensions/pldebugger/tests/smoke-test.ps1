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
    throw 'Untrusted pldebugger SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '[.\s]')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pldebugger-smoke-' + [Guid]::NewGuid().ToString('N'))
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
$serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=plugin_debugger"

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
        throw 'Server startup failed with shared_preload_libraries=plugin_debugger'
    }

    $sql = @"
SET TIME ZONE 'UTC';
CREATE EXTENSION pldbgapi;

DO `$`$
DECLARE
    actual_version text;
    proxy_ok boolean;
BEGIN
    SELECT extversion INTO actual_version
    FROM pg_extension
    WHERE extname = 'pldbgapi';

    IF actual_version IS DISTINCT FROM '$expectedSqlVersion' THEN
        RAISE EXCEPTION 'Expected pldbgapi SQL version $expectedSqlVersion, got %', actual_version;
    END IF;

    SELECT serverversionnum = current_setting('server_version_num')::integer
           AND serverprocessid = pg_backend_pid()
           AND proxyapiver > 0
    INTO proxy_ok
    FROM pldbg_get_proxy_info();

    IF proxy_ok IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'pldbg_get_proxy_info() did not return expected server metadata';
    END IF;
END
`$`$;

DROP EXTENSION pldbgapi;
"@
    $sql | & $psql @psqlArgs -f -
    if ($LASTEXITCODE -ne 0) {
        throw 'pldebugger smoke failed'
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
            Get-Content -LiteralPath $log -Tail 120
        }
        if ($passed -and (Test-Path -LiteralPath $root)) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "PASS: pldebugger PG$PostgreSqlMajor functional smoke test"
