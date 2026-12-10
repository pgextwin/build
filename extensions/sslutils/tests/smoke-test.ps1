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
    throw 'Untrusted sslutils SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('sslutils-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$keyFile = Join-Path $data 'test-ca.key'  # sslutils requires key paths inside PGDATA (PATH_NOT_IN_PGDATA)
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" start
    if ($LASTEXITCODE -ne 0) { throw 'pg_ctl start failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    $psql = Join-Path $bin 'psql.exe'
    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -c "CREATE EXTENSION sslutils;"
    if ($LASTEXITCODE -ne 0) { throw 'CREATE EXTENSION sslutils failed' }

    $privKey = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -t -A -c "SELECT openssl_rsa_generate_key(2048);") -join "`n"
    if ($LASTEXITCODE -ne 0 -or $privKey -notmatch 'PRIVATE KEY') {
        throw 'openssl_rsa_generate_key(2048) failed'
    }
    [IO.File]::WriteAllText($keyFile, $privKey.Trim() + "`n", [Text.UTF8Encoding]::new($false))

    $keyFileSql = $keyFile.Replace('\', '/').Replace("'", "''")
    $sqlBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

DO $smoke$
DECLARE
    ext_ver text;
    fn_ver text;
    owner_exists boolean;
    priv_key text;
    csr_pem text;
    crt_pem text;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'sslutils';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong sslutils extension version: %', ext_ver;
    END IF;

    fn_ver := sslutils_version();
    IF fn_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong sslutils_version(): %', fn_ver;
    END IF;

    SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sslutils_owner') INTO owner_exists;
    IF NOT owner_exists THEN
        RAISE EXCEPTION 'Expected sslutils_owner role to be created';
    END IF;

    priv_key := pg_catalog.pg_read_file('@@KEY_FILE_SQL@@');
    csr_pem := openssl_rsa_key_to_csr(
        priv_key,
        'pgextwin-smoke',
        'JP',
        'Hyogo',
        'Miki',
        'pgextwin',
        'smoke@example.invalid'
    );
    IF csr_pem IS NULL OR csr_pem NOT LIKE '%CERTIFICATE REQUEST%' THEN
        RAISE EXCEPTION 'openssl_rsa_key_to_csr() did not return a PEM CSR';
    END IF;

    crt_pem := openssl_csr_to_crt(csr_pem, NULL, '@@KEY_FILE_SQL@@', 30);
    IF crt_pem IS NULL OR crt_pem NOT LIKE '%BEGIN CERTIFICATE%' THEN
        RAISE EXCEPTION 'openssl_csr_to_crt() did not return a PEM certificate';
    END IF;
END
$smoke$;

DROP EXTENSION sslutils;
'@
    $sqlBody = $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion.Replace("'", "''"))
    $sqlBody = $sqlBody.Replace('@@KEY_FILE_SQL@@', $keyFileSql)
    [IO.File]::WriteAllText($sqlFile, $sqlBody, [Text.UTF8Encoding]::new($false))

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path -LiteralPath $log) {
            Get-Content -LiteralPath $log | ForEach-Object { Write-Host $_ }
        }
        throw 'sslutils functional smoke test SQL failed'
    }

    Write-Host "sslutils smoke test passed on PostgreSQL $PostgreSqlMajor (SQL $expectedSqlVersion)."
}
finally {
    if ($started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data stop -m fast | Out-Null
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
