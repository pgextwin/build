[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PgRoot,
 [Parameter(Mandatory)][int]$PgPort,
 [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PostgreSqlMajor -notin (15..19) -or -not [System.OperatingSystem]::IsWindows()) { throw 'Wrong Windows PostgreSQL smoke context' }
$initdb = Join-Path $PgRoot 'bin/initdb.exe'
$ctl = Join-Path $PgRoot 'bin/pg_ctl.exe'
$psql = Join-Path $PgRoot 'bin/psql.exe'
$work = [IO.Directory]::CreateTempSubdirectory('pgextwin-admission-').FullName
$data = Join-Path $work data
$log = Join-Path $work postgres.log
$opts = "-p $PgPort -c listen_addresses=127.0.0.1"
$argsPsql = @('-X','-h','127.0.0.1','-p',$PgPort,'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1')
try {
 & $initdb -D $data -U postgres -A trust --encoding=UTF8 --no-locale
 if ($LASTEXITCODE) { throw 'Failed to initialize disposable loopback cluster' }
 & $ctl -D $data -l $log -o $opts -w start
 if ($LASTEXITCODE) { throw 'Failed to start test cluster on loopback' }
 & $psql @argsPsql -f (Join-Path $PSScriptRoot 'setup.sql')
 if ($LASTEXITCODE) { throw 'Candidate test failed: setup' }
 & $psql @argsPsql -f (Join-Path $PSScriptRoot 'first.sql')
 if ($LASTEXITCODE) { throw 'Candidate test failed: first' }
 & $psql @argsPsql -f (Join-Path $PSScriptRoot 'second.sql')
 if ($LASTEXITCODE) { throw 'Candidate test failed: second' }
 & $psql @argsPsql -f (Join-Path $PSScriptRoot 'cleanup.sql')
 if ($LASTEXITCODE) { throw 'Candidate test failed: cleanup' }
 Write-Host "PGEXTWIN_ADMISSION_SMOKE_OK extension=pgtt pg=$PostgreSqlMajor"
} catch {
 if (Test-Path -LiteralPath $log) {Get-Content -LiteralPath $log -Tail 80}
 throw
} finally {
 if (Test-Path -LiteralPath (Join-Path $data postmaster.pid)) {
  & $ctl -D $data -m fast -w stop
  if ($LASTEXITCODE) { throw 'Test cluster failed to stop' }
 }
 Remove-Item -LiteralPath $work -Recurse -Force
}
