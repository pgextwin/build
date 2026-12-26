#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PgRoot,
    [Parameter(Mandatory=$true)][int]$PgPort,
    [Parameter(Mandatory=$true)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PostgreSqlMajor -notin (15..19) -or $PgPort -ne 15432) { throw 'Unexpected ip4r smoke environment' }
$bin = Join-Path $PgRoot 'bin'
$version = & (Join-Path $bin 'pg_config.exe') --version
if ($LASTEXITCODE -ne 0 -or $version -cnotmatch ('^PostgreSQL '+$PostgreSqlMajor+'\.[0-9]+$')) { throw "Unexpected version: $version" }
$root = [IO.Directory]::CreateTempSubdirectory('ip4r-regression-').FullName
$data = Join-Path $root 'data'
$log = Join-Path $root 'postgres.log'
$pwFile = Join-Path $root 'initpw'
$old = $env:PGPASSWORD
try {
    $password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    [IO.File]::WriteAllText($pwFile,$password,[Text.Encoding]::ASCII)
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A scram-sha-256 "--pwfile=$pwFile" --encoding=UTF8 --no-locale
    if ($LASTEXITCODE) { throw 'ip4r regression initdb failed' }
    Remove-Item -LiteralPath $pwFile -Force
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" -w start
    if ($LASTEXITCODE) { throw 'ip4r regression temporary server failed' }
    $env:PGPASSWORD=$password
    $script = Join-Path $PSScriptRoot 'gist-regression.sql'
    $out = @(& (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $script)
    $ret = $LASTEXITCODE
    $out | ForEach-Object { Write-Host $_ }
    if ($ret -ne 0 -or @($out | Where-Object { $_ -ceq 'IP4R_GIST_REGRESSION_OK assertions=7' }).Count -ne 1 -or
        @($out | Where-Object { $_ -ceq 'IP4R_POSIX_FFS_SMOKE_OK assertions=8' }).Count -ne 1) {
        throw 'IPv4/IPv6/dual-family GiST or netmask/formatting regression failed'
    }
} catch {
    if (Test-Path -LiteralPath $log -PathType Leaf) { Get-Content -LiteralPath $log -Tail 100 | ForEach-Object { Write-Host $_ } }
    throw
} finally {
    $env:PGPASSWORD=$old
    if (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid') -PathType Leaf) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate -w stop | Out-Null
        if ($LASTEXITCODE) { Write-Warning 'Temporary server cleanup failed' }
    }
    Remove-Item -LiteralPath $root -Recurse -Force
}
