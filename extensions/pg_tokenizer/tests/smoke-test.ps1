[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PgRoot,
    [Parameter(Mandatory=$true)][int]$PgPort,
    [Parameter(Mandatory=$true)][ValidateSet(15,16,17,18)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=[IO.Directory]::CreateTempSubdirectory('pgextwin-pg_tokenizer-').FullName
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
    Run-Bounded (Join-Path $bin 'initdb.exe') @('-D',$data,'-U','postgres','--auth=trust','-E','UTF8','--locale=C','--no-instructions') 120 'initdb'
    Run-Bounded $pgCtl @('-D',$data,'-l',$log,'-o',"-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_tokenizer",'-w','-t','45','start') 65 'baseline-start'
    $baseline=Join-Path $root 'baseline-raw.txt'
    Run-Bounded $psql @('-X','-w','-h','127.0.0.1','-p',([string]$PgPort),'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-At','-f',(Join-Path $PSScriptRoot 'baseline-smoke.sql'),'-o',$baseline) 120 'baseline-smoke'
    $smokeText=([IO.File]::ReadAllText($baseline,[Text.UTF8Encoding]::new($false)) -replace "`r`n","`n").TrimEnd("`n")
$smokeChecks = @(
    'extversion=0.1.1',
    'analyzer_en={postgresql,power,open,sourc,object,relat,databas,system,15,year,activ,develop}',
    'bert_tokens={2695,17603,2015,4160,2140,2003,1037,3928,1010,2330,1011,3120,4874,1011,28771,7809,2291,1012,2009,2038,2058,2321,2086,1997,3161,2458,1012}',
    'llmlingua2_tokens={2795,7134,158897,83,10,113138,4,9803,9,60427,36746,9,25653,43315,63399,5426,5,1650,1556,645,423,5369,111,36457,34754,5}',
    'jieba_full={我们,中,出,了,一个,叛徒}',
    'ngram_tokens={Qu,Qui,ui,uic,ic,ick,ck,Quick,fo,fox,ox}',
    'custom_stopwords={apple}',
    'custom_synonym={pgsql,index}',
    'custom_model_roundtrip=true',
    'removed_gemma2b=true',
    'removed_wiki_tocken=true',
    'hf_model_tokens={0,1,2}'
)
foreach ($check in $smokeChecks) {
    if ($smokeText -notmatch [regex]::Escape($check)) { throw "Smoke check missing/false: $check" }
}
Write-Host "Smoke: all $($smokeChecks.Count) checks passed"

    Run-Bounded $psql @('-X','-w','-h','127.0.0.1','-p',([string]$PgPort),'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-c','CREATE DATABASE pg_tokenizer_contract') 45 'functional-db'
    Run-Bounded (Join-Path $PSHOME 'pwsh.exe') @('-NoProfile','-NonInteractive','-File',(Join-Path $PSScriptRoot 'functional-smoke.ps1'),'-PgRoot',$PgRoot,'-Port',([string]$PgPort),'-Database','pg_tokenizer_contract') 120 'functional-smoke'
    $result=Get-Content -LiteralPath (Join-Path $root 'functional-smoke.stdout') -Raw
    if ($result -notmatch [regex]::Escape('[pg_tokenizer] All 9 functional guarantee assertions passed.')) {throw 'Existing functional result differs'}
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
