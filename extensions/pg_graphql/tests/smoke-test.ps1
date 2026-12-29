[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PgRoot,[Parameter(Mandatory=$true)][int]$PgPort,[Parameter(Mandatory=$true)][int]$PostgreSqlMajor)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($PostgreSqlMajor -notin @(15,16,17,18) -or $PgPort -lt 1024 -or $PgPort -gt 65535) { throw 'Unexpected candidate PG major or port' }
$bin=Join-Path $PgRoot 'bin'
$version=(& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL '+$PostgreSqlMajor+'[.]')) { throw 'Wrong PostgreSQL distribution' }
$root=[IO.Directory]::CreateTempSubdirectory('pgextwin-graphql-smoke-').FullName
$data=Join-Path $root 'data';$pgLog=Join-Path $root 'pg.log'
$pgCtl=Join-Path $bin 'pg_ctl.exe';$running=$false;$initialized=$false
function N([string]$exe,[string[]]$argv) { & $exe @argv | Out-Host; if ($LASTEXITCODE -ne 0) { throw "$exe exit $LASTEXITCODE" } }
try {
    N (Join-Path $bin 'initdb.exe') @('-D',$data,'-U','postgres','-A','trust','--no-locale','--encoding=UTF8')
    $initialized=$true
    $startOut=Join-Path $root 'pgctl-start.stdout';$startErr=Join-Path $root 'pgctl-start.stderr'
    $argsStart=@('-D',('"'+$data+'"'),'-l',('"'+$pgLog+'"'),'-o',('"-h 127.0.0.1 -p '+$PgPort+'"'),'-t','60','-w','start')
    $running=$true
    $proc=Start-Process -FilePath $pgCtl -ArgumentList $argsStart -PassThru -NoNewWindow -RedirectStandardOutput $startOut -RedirectStandardError $startErr
    try {
        if (-not $proc.WaitForExit(90000)) { throw 'pg_ctl parent startup timeout' }
        if ($proc.ExitCode -ne 0) { throw "pg_ctl start exit $($proc.ExitCode)" }
    } finally { $proc.Dispose() }
    N (Join-Path $bin 'psql.exe') @('-X','-v','ON_ERROR_STOP=1','-h','127.0.0.1','-p',[string]$PgPort,'-U','postgres','-d','postgres','-f',(Join-Path $PSScriptRoot 'smoke.sql'))
    N $pgCtl @('-D',$data,'-m','fast','-w','stop')
    $running=$false
} finally {
    if ($initialized -and $running) {
        & $pgCtl -D $data -m immediate -w stop | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Owned smoke PostgreSQL cleanup failed' }
    }
    Remove-Item -LiteralPath $root -Recurse -Force
}
