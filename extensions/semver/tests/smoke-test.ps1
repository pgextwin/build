[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$PgRoot,
    [Parameter(Mandatory)] [int]$PgPort,
    [Parameter(Mandatory)] [int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$config = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../extension.json') | ConvertFrom-Json
if ($PostgreSqlMajor -notin $config.postgresql.majors) { throw "Unexpected PostgreSQL major: $PostgreSqlMajor" }
$bin = Join-Path $PgRoot 'bin'
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $base ('semver-smoke-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($root)
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sql = Join-Path $PSScriptRoot 'smoke.sql'
$started = $false
try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'semver initdb failed' }
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -w -o "-p $PgPort -c listen_addresses=127.0.0.1" start
    if ($LASTEXITCODE -ne 0) { throw 'semver PostgreSQL startup failed' }
    $started = $true
    & (Join-Path $bin 'psql.exe') -X -h 127.0.0.1 -p $PgPort -U postgres -d postgres --set=ON_ERROR_STOP=1 -f $sql
    if ($LASTEXITCODE -ne 0) { throw 'semver SQL assertions failed' }
}
finally {
    if ($started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate -w stop
        if ($LASTEXITCODE -ne 0) { throw 'semver shutdown failed' }
    }
    if (Test-Path -LiteralPath $log -PathType Leaf) { Get-Content -LiteralPath $log -Tail 30 }
    Remove-Item -LiteralPath $root -Recurse -Force
}
