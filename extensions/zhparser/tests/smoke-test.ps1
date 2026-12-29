[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PgRoot,
    [Parameter(Mandatory=$true)][int]$PgPort,
    [Parameter(Mandatory=$true)][ValidateSet(15,16,17,18,19)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=[IO.Directory]::CreateTempSubdirectory('pgextwin-zhparser-').FullName
$data=Join-Path $root 'data'
$log=Join-Path $root 'postgres.log'
$bin=Join-Path $PgRoot 'bin'
$pgCtl=Join-Path $bin 'pg_ctl.exe'
$psql=Join-Path $bin 'psql.exe'
$env:PGUSER='postgres'
$env:PGCLIENTENCODING='UTF8'
function Run-Bounded([string]$Exe,[string[]]$ArgsList,[int]$Seconds,[string]$Label) {
 if (@($ArgsList | Where-Object { $_.Contains('"') }).Count) { throw 'Unexpected quoted process argument' }
 $quoted=($ArgsList | ForEach-Object { '"' + $_ + '"' }) -join ' '
 $stdout=Join-Path $root "$Label.stdout"
 $stderr=Join-Path $root "$Label.stderr"
 $proc=Start-Process -FilePath $Exe -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
 try {
  if (-not $proc.WaitForExit($Seconds*1000)) {
   $proc.Kill($true)
   $null=$proc.WaitForExit(30000)
   throw "$Label timed out"
  }
  if ($proc.ExitCode -ne 0) {
   Get-Content -LiteralPath $stdout -Tail 35 -ErrorAction SilentlyContinue | Out-Host
   Get-Content -LiteralPath $stderr -Tail 35 -ErrorAction SilentlyContinue | Out-Host
   throw "$Label failed ($($proc.ExitCode))"
  }
 } finally { $proc.Dispose() }
}

try {
    $version=(& (Join-Path $bin 'pg_config.exe') --version).Trim()
    if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL '+$PostgreSqlMajor+'\.')) {throw 'Unexpected PostgreSQL distribution'}
    Run-Bounded (Join-Path $bin 'initdb.exe') @('-D',$data,'-U','postgres','--auth=trust','-E','UTF8','--no-instructions') 120 'initdb'
    Run-Bounded $pgCtl @('-D',$data,'-l',$log,'-o',"-p $PgPort -c listen_addresses=127.0.0.1",'-w','-t','45','start') 65 'baseline-start'
    $baseline=Join-Path $root 'baseline-raw.txt'
    Run-Bounded $psql @('-X','-w','-h','127.0.0.1','-p',([string]$PgPort),'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-At','-f',(Join-Path $PSScriptRoot 'baseline-smoke.sql'),'-o',$baseline) 120 'baseline-smoke'
    $smokeText=([IO.File]::ReadAllText($baseline,[Text.UTF8Encoding]::new($false)) -replace "`r`n","`n").TrimEnd("`n")
    $stderrText=Get-Content -LiteralPath (Join-Path $root 'baseline-smoke.stderr') -Raw
    if ($stderrText -match 'zhparser set dict.*failed') {throw 'Dictionary load failure NOTICE detected'}
    $smokeChecks = @(
        'extversion=2.3',
        'tokentypes_count=26',
        'tokentype_n=n:noun,名词',
        'dict_multiword_ok=true',
        'rules_special_cpp=true',
        'fts_match=true',
        'punct_ignored=true',
        'dropped_clean=true'
    )
    foreach ($check in $smokeChecks) {
        if ($smokeText -notmatch ('(?m)^' + [regex]::Escape($check) + '$')) {throw "Original baseline smoke assertion missing: $check"}
    }
    Write-Host "PASS: zhparser baseline 8/8"
    Run-Bounded $psql @('-X','-w','-h','127.0.0.1','-p',([string]$PgPort),'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-c','CREATE DATABASE zhparser_contract') 45 'functional-db'
    Run-Bounded (Join-Path $PSHOME 'pwsh.exe') @('-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'functional-smoke.ps1'),'-PgRoot',$PgRoot,'-Port',([string]$PgPort),'-Database','zhparser_contract') 120 'functional-smoke'
    $result=Get-Content -LiteralPath (Join-Path $root 'functional-smoke.stdout') -Raw
    if ($result -notmatch [regex]::Escape('[zhparser] All 8 functional guarantee assertions passed.')) {throw 'Existing functional result differs'}
    Write-Host $result
} finally {
    try {
        if (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')) {
            Run-Bounded $pgCtl @('-D',$data,'-m','fast','-w','-t','30','stop') 45 'stop'
        }
        if (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')) {throw 'Owned smoke PostgreSQL server did not stop'}
    } finally {
        if (!(Test-Path -LiteralPath (Join-Path $data 'postmaster.pid')) -and (Test-Path -LiteralPath $root)) {
            Remove-Item -LiteralPath $root -Recurse -Force
        }
    }
}
