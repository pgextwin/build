[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PgRoot,
 [Parameter(Mandatory)][int]$PgPort,
 [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PostgreSqlMajor -ne 18 -or -not [System.OperatingSystem]::IsWindows()) { throw 'Wrong Windows PostgreSQL smoke context' }
$initdb = Join-Path $PgRoot 'bin/initdb.exe'
$ctl = Join-Path $PgRoot 'bin/pg_ctl.exe'
$psql = Join-Path $PgRoot 'bin/psql.exe'
$work = [IO.Directory]::CreateTempSubdirectory('pgextwin-admission-').FullName
$data = Join-Path $work data
$log = Join-Path $work postgres.log
$opts = "-p $PgPort -c listen_addresses=127.0.0.1"
$argsPsql = @('-X','-h','127.0.0.1','-p',$PgPort,'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1')
$savedPgHost = [Environment]::GetEnvironmentVariable('PGHOST','Process')
try {
 [Environment]::SetEnvironmentVariable('PGHOST','127.0.0.1','Process')
 & $initdb -D $data -U postgres -A trust --encoding=UTF8 --no-locale
 if ($LASTEXITCODE) { throw 'Failed to initialize disposable loopback cluster' }
 & $ctl -D $data -l $log -o $opts -w start
 if ($LASTEXITCODE) { throw 'Failed to start test cluster on loopback' }
 $exe=Join-Path $PgRoot 'bin/pg_bulkload.exe'
 $v=(& $exe --version) -join "`n"
 if ($LASTEXITCODE -or $v -notmatch 'pg_bulkload 3\.1\.23') {throw 'Unexpected CLI version'}
 & $psql @argsPsql -c 'CREATE EXTENSION pg_bulkload' -c 'CREATE TABLE numbers(i int PRIMARY KEY,name text NOT NULL)'
 if ($LASTEXITCODE) {throw 'Cannot install exact extension'}
 $csv=(Join-Path $work 'input.csv').Replace('\','/')
 [IO.File]::WriteAllText($csv,"1,Alpha`n2,Beta`n3,Alpha`n",[Text.UTF8Encoding]::new($false))
 $ctlFile=Join-Path $work 'load.ctl'
 [IO.File]::WriteAllText($ctlFile,"TYPE = CSV`nINPUT = $csv`nOUTPUT = numbers`nWRITER = BUFFERED`n",[Text.UTF8Encoding]::new($false))
 & $exe '-h' '127.0.0.1' '-p' $PgPort '-U' 'postgres' '-d' 'postgres' $ctlFile
 if ($LASTEXITCODE) {throw 'Buffered CSV command failed'}
 $v=(& $psql @argsPsql -tAX -c "SELECT string_agg(i::text||':'||name,',' ORDER BY i) FROM numbers").Trim()
 if ($LASTEXITCODE -or $v -cne '1:Alpha,2:Beta,3:Alpha') {throw 'Buffered CLI did not load exactly expected data'}
 $v=(& $psql @argsPsql -tAX -c "SELECT extversion FROM pg_extension WHERE extname='pg_bulkload'").Trim()
 if ($LASTEXITCODE -or $v -cne '3.1.23') {throw 'Unexpected SQL package version'}
 Write-Host 'VERIFIED_18_BULKLOAD_BUFFERED_ROWS=3'
 & $psql @argsPsql -c 'CREATE TABLE parallel_numbers(i int NOT NULL,name text NOT NULL)'
 if ($LASTEXITCODE) {throw 'Cannot create isolated parallel test table'}
 $parallelCsv=(Join-Path $work 'ipc.csv').Replace('\','/')
 $parallelCtl=Join-Path $work 'ipc.ctl'
 [IO.File]::WriteAllText($parallelCtl,"TYPE = CSV`nINPUT = $parallelCsv`nOUTPUT = parallel_numbers`nWRITER = PARALLEL`n",[Text.UTF8Encoding]::new($false))
 $rows=@("11:Alpha,12:Beta,13:Gamma", "11:Alpha,12:Beta,13:Gamma,21:Delta,22:Epsilon,23:Zeta")
 $dataSets=@("11,Alpha`n12,Beta`n13,Gamma`n", "21,Delta`n22,Epsilon`n23,Zeta`n")
 for ($i=0; $i -lt $dataSets.Count; $i++) {
  [IO.File]::WriteAllText($parallelCsv,$dataSets[$i],[Text.UTF8Encoding]::new($false))
  & $exe '-h' '127.0.0.1' '-p' $PgPort '-U' 'postgres' '-d' 'postgres' $parallelCtl
  if ($LASTEXITCODE) {throw "Parallel native IPC load failed: round $($i + 1)"}
  $vp=(& $psql @argsPsql -tAX -c "SELECT string_agg(i::text||':'||name,',' ORDER BY i) FROM parallel_numbers").Trim()
  if ($LASTEXITCODE -or $vp -cne $rows[$i]) {throw "Parallel native IPC loaded unexpected data: round $($i + 1)"}
 }
 Write-Host 'VERIFIED_18_BULKLOAD_PARALLEL_IPC_ROWS=6 rounds=2'
 Write-Host 'PGEXTWIN_ADMISSION_SMOKE_OK extension=pg_bulkload pg=18'
} catch {
 if (Test-Path -LiteralPath $log) {Get-Content -LiteralPath $log -Tail 80}
 throw
} finally {
 [Environment]::SetEnvironmentVariable('PGHOST',$savedPgHost,'Process')
 if (Test-Path -LiteralPath (Join-Path $data postmaster.pid)) {
  & $ctl -D $data -m fast -w stop
  if ($LASTEXITCODE) { throw 'Test cluster failed to stop' }
 }
 Remove-Item -LiteralPath $work -Recurse -Force
}
