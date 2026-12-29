[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][int]$PgPort,
    [Parameter(Mandatory = $true)][ValidateSet(15,16,17,18,19)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}
$root = [IO.Directory]::CreateTempSubdirectory('pgextwin-pg-uuidv7-').FullName
$data = Join-Path $root 'data'
$log = Join-Path $root 'postgres.log'
try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1 -c timezone=UTC" -w start
    if ($LASTEXITCODE -ne 0) { throw 'pg_ctl start failed' }
    $rows = @(& (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -At -f (Join-Path $PSScriptRoot 'smoke.sql'))
    if ($LASTEXITCODE -ne 0) { throw 'pg_uuidv7 smoke failed' }
    foreach ($check in @('extversion=1.8', 'generate_version_variant=true', 'generate_recent=true',
                         'extract_timestamptz_vector=true', 'extract_timestamp_vector=true',
                         'construct_timestamptz_zero=true', 'construct_timestamp_zero=true',
                         'roundtrip_timestamptz=true', 'roundtrip_timestamp=true')) {
        if (@($rows | Where-Object { $_ -ceq $check }).Count -ne 1) { throw "Smoke check missing/false: $check" }
    }
    Write-Host 'PASS: pg_uuidv7 9/9 existing smoke checks'
}
finally {
    try {
        if (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')) {
            & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate -w stop
            if ($LASTEXITCODE -ne 0) { throw 'pg_ctl stop failed' }
        }
    } finally {
        if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    }
}
