#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PgRoot,
    [Parameter(Mandatory)][int]$PgPort,
    [Parameter(Mandatory)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($PostgreSqlMajor -notin @(15,16,17,18,19)) { throw 'Unsupported PostgreSQL major' }
$bin=Join-Path $PgRoot 'bin'
$pgConfig=Join-Path $bin 'pg_config.exe'
$version=(& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -cne ("PostgreSQL " + (@{15='15.20';16='16.16';17='17.12';18='18.7';19='19.0'}[[int]$PostgreSqlMajor]))) { throw 'Central smoke PG mismatch' }
$root=[IO.Directory]::CreateTempSubdirectory('pg-parquet-central-smoke-').FullName
$data=Join-Path $root 'data'
$log=Join-Path $root 'server.log'
$pgCtl=Join-Path $bin 'pg_ctl.exe'
$receipt=Join-Path $PSScriptRoot '../build/pg-parquet-functional.json'
$oldAllowHttp=$env:ALLOW_HTTP
$oldNoProxy=$env:NO_PROXY
$started=$false
$facts=$null
function Invoke-Bounded([string]$Exe,[string[]]$ArgsList,[int]$Seconds,[string]$Label) {
    if (@($ArgsList | Where-Object {$_.Contains('"')}).Count) { throw 'Unexpected quoted process argument' }
    $argsString=($ArgsList | ForEach-Object {'"'+$_+'"'}) -join ' '
    $stdout=Join-Path $root "$Label.stdout"
    $stderr=Join-Path $root "$Label.stderr"
    $p=Start-Process -FilePath $Exe -ArgumentList $argsString -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        if (!$p.WaitForExit($Seconds*1000)) { $p.Kill($true); $p.WaitForExit(); throw "$Label timed out" }
        if ($p.ExitCode -ne 0) {
            Get-Content -LiteralPath $stderr -Tail 25 | Out-Host
            throw "$Label failed ($($p.ExitCode))"
        }
        Get-Content -LiteralPath $stdout | Out-Host
    } finally { $p.Dispose() }
}
try {
    Invoke-Bounded (Join-Path $bin 'initdb.exe') @('-D',$data,'-U','postgres','--auth=trust','-E','UTF8') 120 'initdb'
    @("port=$PgPort","listen_addresses='127.0.0.1'","shared_preload_libraries='pg_parquet'") |
        Add-Content -LiteralPath (Join-Path $data 'postgresql.conf') -Encoding ascii
    # Only the exact existing literal loopback HTTP fixture requests plaintext HTTP.
    $env:ALLOW_HTTP='1'
    $env:NO_PROXY='127.0.0.1,localhost'
    $started=$true
    Invoke-Bounded $pgCtl @('-D',$data,'-l',$log,'-w','-t','30','start') 45 'pg-start'
    Invoke-Bounded (Join-Path $bin 'psql.exe') @('-X','-w','-h','127.0.0.1','-p',"$PgPort",'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-c',"CREATE EXTENSION pg_parquet; DO 'BEGIN IF (SELECT extversion FROM pg_extension WHERE extname = ''pg_parquet'') IS DISTINCT FROM ''0.6.2'' THEN RAISE EXCEPTION ''wrong extension version''; END IF; END';") 60 'create-extension'
    # Reuse byte-identical #1875 SQL, HTTP server and bounded witness runner.
    $facts=& (Join-Path $PSScriptRoot 'functional-smoke.ps1') -PgRoot $PgRoot -PgPort $PgPort -PostgreSqlMajor $PostgreSqlMajor -FixtureRoot $root
    if (!$facts.fixtureScratchRemoved -or !$facts.fixtureProcessStopped -or $facts.assertions.Count -ne 10) { throw 'Functional witness incomplete' }
    Invoke-Bounded $pgCtl @('-D',$data,'-m','fast','-w','-t','30','stop') 45 'pg-stop'
    $started=$false
} finally {
    try {
        if ($started -and (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
            Invoke-Bounded $pgCtl @('-D',$data,'-m','fast','-w','-t','30','stop') 45 'pg-stop-cleanup'
        }
    } finally {
        $env:ALLOW_HTTP=$oldAllowHttp
        $env:NO_PROXY=$oldNoProxy
    }
    # Owned fresh test cluster only, removed after the server stopped/never started.
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
}
[ordered]@{status='pass';pgMajor=$PostgreSqlMajor;createExtension=$true;functionalAssertions=$facts.assertions;httpLoopback=$facts.http;functionalFixtureStopped=$facts.fixtureProcessStopped;functionalScratchRemoved=$facts.fixtureScratchRemoved;pgScratchRemoved=(!(Test-Path -LiteralPath $root))} |
    ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $receipt -Encoding utf8NoBOM
