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
$sql = Join-Path $PSScriptRoot 'functional.sql'
$opts = "-p $PgPort -c listen_addresses=127.0.0.1"
$argsPsql = @('-X','-h','127.0.0.1','-p',$PgPort,'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1')
try {
 & $initdb -D $data -U postgres -A trust --encoding=UTF8 --no-locale
 if ($LASTEXITCODE) { throw 'Failed to initialize disposable loopback cluster' }
 & $ctl -D $data -l $log -o $opts -w start
 if ($LASTEXITCODE) { throw 'Failed to start test cluster on loopback' }
 & $psql @argsPsql -c "LOAD 'safeupdate'" -f $sql
 if ($LASTEXITCODE) { throw 'safeupdate session smoke failed' }
 & $ctl -D $data -l $log -o "$opts -c shared_preload_libraries=safeupdate" -m fast -w restart
 if ($LASTEXITCODE) { throw 'Failed to restart with safeupdate shared preload' }
 & $psql @argsPsql -f $sql
 if ($LASTEXITCODE) { throw 'safeupdate shared preload smoke failed' }
 Write-Host "PGEXTWIN_ADMISSION_SMOKE_OK extension=safeupdate pg=$PostgreSqlMajor"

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
