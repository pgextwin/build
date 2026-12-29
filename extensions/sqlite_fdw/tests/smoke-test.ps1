#Requires -Version 7.0
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PgRoot,
 [Parameter(Mandatory)][int]$PgPort,
 [Parameter(Mandatory)][int]$PostgreSqlMajor
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ($PostgreSqlMajor -notin @(18)) {throw 'Unsupported PostgreSQL major'}
$bin=Join-Path $PgRoot 'bin'
$v=(& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $v -cne 'PostgreSQL 18.7') {throw 'Wrong PG18 host'}
$c=Get-Content -LiteralPath (Join-Path $PSScriptRoot '../input.json') -Raw | ConvertFrom-Json
$root=[IO.Directory]::CreateTempSubdirectory('sqlite_fdw-central-smoke-').FullName
$data=Join-Path $root 'data'; $log=Join-Path $root 'pg.log'; $pgCtl=Join-Path $bin 'pg_ctl.exe'
$pgStarted=$false;$checks=@()
function Run-Bounded([string]$Exe,[string[]]$Arg,[int]$Seconds,[string]$Name) {
 if (@($Arg | Where-Object {$_.Contains('"')}).Count) {throw 'Unexpected quoted argument'}
 $quoted=($Arg | ForEach-Object {'"'+$_+'"'}) -join ' '
 $out=Join-Path $root "$Name.stdout"; $err=Join-Path $root "$Name.stderr"
 $proc=Start-Process -FilePath $Exe -ArgumentList $quoted -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
 try {
  if (!$proc.WaitForExit($Seconds*1000)) {$proc.Kill($true);$proc.WaitForExit();throw "$Name timed out"}
  if ($proc.ExitCode -ne 0) {Get-Content -LiteralPath $err -Tail 25 | Out-Host;throw "$Name failed ($($proc.ExitCode))"}
 } finally {$proc.Dispose()}
}
try {
 $seedDir=Join-Path $root 'sqlite'
 [void][IO.Directory]::CreateDirectory($seedDir)
 $dbPath=Join-Path $seedDir 'smoke.db'
 $shell=Join-Path $PSScriptRoot '../build/probe/sqlite3.exe'
 Run-Bounded $shell @($dbPath,"CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, val REAL); INSERT INTO items VALUES(1,'alpha',1.5),(2,'beta',2.5);") 60 'sqlite-seed'
 # Same existing test access for SQLite journals; confined to owned DB scratch only.
 & icacls.exe $seedDir /grant 'Everyone:(OI)(CI)F' | Out-Null
 if ($LASTEXITCODE -ne 0) {throw 'Owned seed directory ACL preparation failed'}
 & icacls.exe $dbPath /grant 'Everyone:F' | Out-Null
 if ($LASTEXITCODE -ne 0) {throw 'Owned seed DB ACL preparation failed'}
 Run-Bounded (Join-Path $bin 'initdb.exe') @('-D',$data,'-U','postgres','--auth=trust','-E','UTF8') 120 'initdb'
 @("port=$PgPort","listen_addresses='127.0.0.1'") | Add-Content -LiteralPath (Join-Path $data 'postgresql.conf') -Encoding ascii
 $pgStarted=$true
 Run-Bounded $pgCtl @('-D',$data,'-l',$log,'-w','-t','30','start') 45 'pg-start'
 Run-Bounded (Join-Path $bin 'psql.exe') @('-X','-w','-h','127.0.0.1','-p',"$PgPort",'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-v',('dbpath='+($dbPath -replace '\\','/')),'-At','-f',(Join-Path $PSScriptRoot 'smoke.sql')) 120 'sql'
 $lines=@(Get-Content -LiteralPath (Join-Path $root 'sql.stdout'))
 foreach ($marker in $c.smokeMarkers) {
  if (@($lines | Where-Object {$_ -ceq $marker}).Count -ne 1) {throw "Existing smoke marker missing/false: $marker"}
  $checks+=($marker.Split('=')[0].Replace('_','-'))
 }
 if ($checks.Count -ne 8 -or (Compare-Object $checks @($c.functionalAssertions) -CaseSensitive)) {throw 'Existing smoke assertion roster differs'}
 Run-Bounded $pgCtl @('-D',$data,'-m','fast','-w','-t','30','stop') 45 'pg-stop'
 if (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')) {throw 'Owned PostgreSQL server did not stop'}
 $pgStarted=$false
} finally {
 if ($pgStarted -and (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
  Run-Bounded $pgCtl @('-D',$data,'-m','fast','-w','-t','30','stop') 45 'pg-stop-cleanup'
 }
 if (!(Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {Remove-Item -LiteralPath $root -Recurse -Force}
}
[ordered]@{status='pass';pgMajor=18;functionalAssertions=$checks;pgScratchRemoved=(!(Test-Path -LiteralPath $root));serverStopped=(!(Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')));loopbackOnly=$true} |
 ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot '../build/sqlite_fdw-functional.json') -Encoding utf8NoBOM
