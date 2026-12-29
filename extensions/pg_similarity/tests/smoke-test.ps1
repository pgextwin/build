[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PgRoot,
    [Parameter(Mandatory = $true)][int]$PgPort,
    [Parameter(Mandatory = $true)][ValidateSet(15,16,17,18,19)][int]$PostgreSqlMajor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL ' + $PostgreSqlMajor + '\.')) {
    throw 'Unexpected PostgreSQL major'
}
$work = [IO.Directory]::CreateTempSubdirectory('pg_similarity-smoke-').FullName
$dataDir = Join-Path $work 'data'
$logFile = Join-Path $work 'postgres.log'
$pgCtl = Join-Path $bin 'pg_ctl.exe'
$started = $false
function Invoke-Bounded([string]$Exe,[string[]]$ArgsList,[int]$Seconds,[string]$Label) {
    $stdout = Join-Path $work "$Label.stdout"
    $stderr = Join-Path $work "$Label.stderr"
    if (@($ArgsList | Where-Object { $_.Contains('"') }).Count) { throw 'Unexpected quoted process argument' }
    $quoted = ($ArgsList | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $proc = Start-Process -FilePath $Exe -ArgumentList $quoted -NoNewWindow -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        if (!$proc.WaitForExit($Seconds * 1000)) { $proc.Kill($true); throw "$Label timed out" }
        $exit = $proc.ExitCode
        Get-Content -LiteralPath $stdout -Tail 40 -ErrorAction SilentlyContinue | Out-Host
        Get-Content -LiteralPath $stderr -Tail 40 -ErrorAction SilentlyContinue | Out-Host
        if ($exit -ne 0) { throw "$Label failed ($exit)" }
    } finally { $proc.Dispose() }
}
try {
    & (Join-Path $bin 'initdb.exe') -D $dataDir -U postgres --auth=trust -E UTF8 --no-instructions
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }
    @"
port=$PgPort
listen_addresses='127.0.0.1'
"@ | Add-Content -LiteralPath (Join-Path $dataDir 'postgresql.conf') -Encoding ascii
    $started = $true
    Invoke-Bounded $pgCtl @('-D',$dataDir,'-l',$logFile,'-w','-t','30','start') 45 'pg-start'
    $smokeSql = Join-Path $PSScriptRoot 'smoke.sql'
    $smokeOutput = @(& (Join-Path $bin 'psql.exe') -X -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -At -f $smokeSql 2>&1)
    $psqlExit = $LASTEXITCODE
    $smokeOutput | ForEach-Object { Write-Host $_ }
    if ($psqlExit -ne 0) { throw "psql smoke failed with exit code $psqlExit" }
    $smokeText = $smokeOutput -join "`n"
    $checks = @('extversion=1.0', 'qgram_vector=true', 'qgram_empty_empty=true',
                'qgram_empty_euler=true', 'qgram_a_b=true', 'qgram_a_a=true',
                'qgram_japanese_same=true', 'qgram_japanese_prefix=true',
                'gin_qgram_match=true', 'gin_qgram_empty=true',
                'gin_qgram_japanese=true', 'gin_block_no_tokens=true',
                'block_case_sensitive=true')
    foreach ($check in $checks) {
        if ($smokeText -notmatch [regex]::Escape($check)) { throw "Smoke check missing/false: $check" }
    }
    Write-Host "Smoke: all $($checks.Count) checks true"
    Invoke-Bounded $pgCtl @('-D',$dataDir,'-m','fast','-w','-t','30','stop') 45 'pg-stop'
    $started = $false
} finally {
    if ($started -and (Test-Path -LiteralPath (Join-Path $dataDir 'postmaster.pid'))) {
        Invoke-Bounded $pgCtl @('-D',$dataDir,'-m','fast','-w','-t','30','stop') 45 'pg-stop-cleanup'
    }
    if (!(Test-Path -LiteralPath (Join-Path $dataDir 'postmaster.pid'))) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
