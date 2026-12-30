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
    throw 'Untrusted orafce SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '[.\s]')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('orafce-smoke-' + [Guid]::NewGuid().ToString('N'))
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
$serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"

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
CREATE EXTENSION orafce;
DO `$`$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'orafce')
        IS DISTINCT FROM '$expectedSqlVersion' THEN
        RAISE EXCEPTION 'Expected orafce SQL version $expectedSqlVersion';
    END IF;
END
`$`$;

DO `$`$
DECLARE
    actual_date date;
BEGIN
    actual_date := oracle.add_months(DATE '2024-01-31', 1);
    IF actual_date IS DISTINCT FROM DATE '2024-02-29' THEN
        RAISE EXCEPTION 'Expected oracle.add_months(2024-01-31, 1) = 2024-02-29, got %', actual_date;
    END IF;
END
`$`$;

DO `$`$
BEGIN
    -- 4.17.4: oracle.remainder() uses the nearest even integer when the
    -- quotient is exactly x.5 (remainder(1, 2) was -1 before 4.17.4).
    IF oracle.remainder(1, 2) IS DISTINCT FROM 1
        OR oracle.remainder(3, 2) IS DISTINCT FROM -1
        OR oracle.remainder(5, 2) IS DISTINCT FROM 1
        OR oracle.remainder(1.5::numeric, 1::numeric) IS DISTINCT FROM -0.5::numeric THEN
        RAISE EXCEPTION 'Expected oracle.remainder() half-even results for 4.17.4';
    END IF;
END
`$`$;

DROP EXTENSION orafce;
"@
    $sql | & $psql @psqlArgs -f -
    if ($LASTEXITCODE -ne 0) {
        throw 'orafce smoke failed'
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

Write-Host "PASS: orafce PG$PostgreSqlMajor functional smoke test"
