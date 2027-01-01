[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$PgRoot,
 [Parameter(Mandatory=$true)][int]$PgPort,
 [Parameter(Mandatory=$true)][int]$PostgreSqlMajor
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($PostgreSqlMajor -ne 17){ throw 'PG17 candidate only' }
$temp=if($env:RUNNER_TEMP){$env:RUNNER_TEMP}else{[IO.Path]::GetTempPath()}
$root=Join-Path $temp ('pgsodium-smoke-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
function Run-Bounded([string]$Exe,[string[]]$ArgsList,[int]$Seconds,[string]$Label) {
 Write-Host "PROBE_PHASE $Label begin"
 $stdout=Join-Path $root "$Label.stdout"
 $stderr=Join-Path $root "$Label.stderr"
 # All arguments here are fixed flags or isolated filesystem paths; reject embedded quotes.
 if(@($ArgsList | Where-Object { $_.Contains('"') }).Count){throw 'Unexpected quoted process argument'}
 $quoted=($ArgsList | ForEach-Object { '"' + $_ + '"' }) -join ' '
 $proc=Start-Process -FilePath $Exe -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
 try {
  if(!$proc.WaitForExit($Seconds*1000)){
   $proc.Kill($true)
   throw "$Label timed out after $Seconds seconds"
  }
  $exit=$proc.ExitCode
  if($exit -ne 0){throw "$Label failed ($exit)"}
  Write-Host "PROBE_PHASE $Label passed"
 } finally { $proc.Dispose() }
}

$data=Join-Path $root 'data'
$pgctl=Join-Path $PgRoot 'bin/pg_ctl.exe'
$pgLog=Join-Path $root 'postgres.log'
$attempted=$false
try {
 Run-Bounded (Join-Path $PgRoot 'bin/initdb.exe') @('-D',$data,'-U','postgres','--auth=trust','-E','UTF8') 90 'initdb'
 $getkeyScript=Join-Path $root 'pgsodium_getkey.cmd'
 Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'getkey/pgsodium_getkey.cmd') -Destination $getkeyScript
 $getkeyConf=$getkeyScript.Replace('\','\\').Replace("'","''")
 @("port=$PgPort","listen_addresses='127.0.0.1'","shared_preload_libraries='pgsodium'","pgsodium.getkey_script='$getkeyConf'") | Add-Content (Join-Path $data 'postgresql.conf') -Encoding ascii
 $attempted=$true
 Run-Bounded $pgctl @('-D',$data,'-l',$pgLog,'-w','-t','30','start') 45 'pg-start'
 if ((Get-Content -Raw -LiteralPath $pgLog) -notmatch 'pgsodium primary server secret key loaded'){throw 'pgsodium primary server secret key loaded log not observed'}
 $keyFile=Join-Path $root 'pgsodium_root.key'
 if (!(Test-Path -LiteralPath $keyFile) -or (Get-Content -Raw -LiteralPath $keyFile).Trim() -notmatch '^[0-9a-f]{64}$'){throw 'scratch key format invalid'}
 & (Join-Path $PSScriptRoot 'smoke-client.ps1') -PgRoot $PgRoot -PgPort $PgPort -PostgreSqlMajor $PostgreSqlMajor
} finally {
 if ($attempted -and (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
  Run-Bounded $pgctl @('-D',$data,'-m','fast','-w','-t','30','stop') 45 'pg-stop'
 }
 Remove-Item -LiteralPath $root -Recurse -Force
}
