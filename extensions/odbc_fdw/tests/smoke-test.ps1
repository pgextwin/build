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
    throw 'Untrusted odbc_fdw SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$driver = Get-OdbcDriver -Name 'ODBC Driver * for SQL Server' -Platform '64-bit' |
    Sort-Object Name -Descending | Select-Object -First 1
if (-not $driver) {
    throw 'The runner has no 64-bit Microsoft ODBC Driver for SQL Server'
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('odbc_fdw-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$pgCtl = Join-Path $bin 'pg_ctl.exe'
$psql = Join-Path $bin 'psql.exe'
$instance = "odbc_fdw_pg$PostgreSqlMajor"

$localDbCreated = $false
$started = $false
$passed = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

function Write-LocalDbDiagnostics {
    param(
        [Parameter(Mandatory = $true)]
        [string]$InstanceName
    )

    Write-Output "----- LocalDB diagnostics ($InstanceName) -----"
    Write-Output "LOCALAPPDATA=$($env:LOCALAPPDATA)"
    Write-Output "USERPROFILE=$($env:USERPROFILE)"
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        Write-Output 'LocalDB error.log path unavailable because LOCALAPPDATA is empty.'
        return
    }
    $errorLogPath = Join-Path $env:LOCALAPPDATA "Microsoft\Microsoft SQL Server Local DB\Instances\$InstanceName\error.log"
    if (Test-Path -LiteralPath $errorLogPath -PathType Leaf) {
        Write-Output "----- LocalDB error.log ($errorLogPath) -----"
        Get-Content -LiteralPath $errorLogPath | ForEach-Object { Write-Output $_ }
    }
    else {
        Write-Output "LocalDB error.log not found at: $errorLogPath"
    }
}

try {
    & SqlLocalDB.exe create $instance
    if ($LASTEXITCODE -ne 0) {
        Write-LocalDbDiagnostics -InstanceName $instance
        throw 'Could not create the LocalDB instance'
    }
    $localDbCreated = $true
    & SqlLocalDB.exe start $instance
    if ($LASTEXITCODE -ne 0) {
        Write-LocalDbDiagnostics -InstanceName $instance
        throw 'Could not start the LocalDB instance'
    }

    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }
    & $pgCtl -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" -w start
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL startup failed' }
    $started = $true

    $sqlBody = @'
SET statement_timeout = '30s';
SHOW server_version;
CREATE EXTENSION odbc_fdw;
CREATE SERVER ci_odbc FOREIGN DATA WRAPPER odbc_fdw
    OPTIONS (odbc_driver :'odbc_driver', odbc_server :'odbc_endpoint',
             odbc_trusted_connection 'yes', odbc_trustservercertificate 'yes',
             odbc_database 'master');
CREATE USER MAPPING FOR CURRENT_USER SERVER ci_odbc;
CREATE FOREIGN TABLE ci_odbc_rows (id integer, label text) SERVER ci_odbc
    OPTIONS (sql_query 'SELECT 1 AS id, CAST(''first'' AS varchar(16)) AS label UNION ALL SELECT 2, NULL');
DO $$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'odbc_fdw')
        IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Expected odbc_fdw SQL version @@EXPECTED_SQL_VERSION@@';
    END IF;
    IF (SELECT array_agg(id ORDER BY id) FROM ci_odbc_rows) IS DISTINCT FROM ARRAY[1, 2]
        OR (SELECT array_agg(label ORDER BY id) FROM ci_odbc_rows)
           IS DISTINCT FROM ARRAY['first', NULL]::text[] THEN
        RAISE EXCEPTION 'ODBC scan returned unexpected rows';
    END IF;
END
$$;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    $psqlArgs = @(
        '-h', '127.0.0.1', '-p', $PgPort, '-U', 'postgres', '-d', 'postgres',
        '-X', '-w', '-v', 'ON_ERROR_STOP=1',
        '-v', "odbc_driver={$($driver.Name)}",
        '-v', "odbc_endpoint=(localdb)\$instance",
        '-f', $sqlFile
    )
    & $psql @psqlArgs
    if ($LASTEXITCODE -ne 0) { throw 'odbc_fdw LocalDB query failed' }
    $passed = $true
    Write-Host "PASS: odbc_fdw PG$PostgreSqlMajor functional smoke test"
}
catch {
    if (Test-Path $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    try {
        if ($started -or (Test-Path (Join-Path $data 'postmaster.pid'))) {
            try { & $pgCtl -D $data -m immediate -w stop | Out-Null }
            catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
        }
    }
    finally {
        if ($localDbCreated) {
            try {
                & SqlLocalDB.exe stop $instance -i | Out-Null
                & SqlLocalDB.exe delete $instance | Out-Null
            }
            catch { Write-Warning "Failed to clean up LocalDB instance ${instance}: $_" }
        }
        if (Test-Path $root) {
            try { Remove-Item $root -Recurse -Force }
            catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
        }
    }
}
