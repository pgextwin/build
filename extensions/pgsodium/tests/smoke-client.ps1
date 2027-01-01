[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PgRoot,[Parameter(Mandatory=$true)][int]$PgPort,[Parameter(Mandatory=$true)][int]$PostgreSqlMajor)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($PostgreSqlMajor -ne 17) { throw 'PG17 candidate only' }
$env:PGCONNECT_TIMEOUT='10'
$env:PGOPTIONS='-c statement_timeout=30000'
$stdout=Join-Path $env:TEMP ('pgsodium-smoke-'+[guid]::NewGuid()+'.stdout')
$stderr=$stdout+'.stderr'
$argsList=@('-X','-w','-h','127.0.0.1','-p',[string]$PgPort,'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-f',(Join-Path $PSScriptRoot 'smoke.sql'))
if(@($argsList | Where-Object { $_.Contains('"') }).Count){throw 'Unexpected quoted process argument'}
$p=Start-Process -FilePath (Join-Path $PgRoot 'bin/psql.exe') -ArgumentList (($argsList | ForEach-Object {'"'+$_+'"'}) -join ' ') -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr
try {
 if (!$p.WaitForExit(90000)) { $p.Kill($true); throw 'Smoke timeout' }
 Get-Content $stdout | Out-Host
 Get-Content $stderr | Out-Host
 if ($p.ExitCode -ne 0) { throw 'Existing smoke assertion failed' }
 Write-Output 'PGSODIUM_CENTRAL_SMOKE_PASS'
} finally { $p.Dispose() }
