[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [int]$PgPort,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw "Unsupported PostgreSQL major for pgtap: $PostgreSqlMajor"
}

$bin = Join-Path $PgRoot "bin"
$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workRoot = Join-Path $tempRoot ("pgtap-pg$PostgreSqlMajor-" + [guid]::NewGuid().ToString("N"))
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "server.log"
$featureSql = Join-Path $PSScriptRoot "test-feature.sql"

New-Item -Path $workRoot -ItemType Directory -Force | Out-Null
$started = $false

try {
    $version = (& (Join-Path $bin "pg_config.exe") --version).Trim()
    if ($LASTEXITCODE -ne 0 -or $version -notmatch "^PostgreSQL\s+$PostgreSqlMajor(?:\.|\s)") {
        throw "Unexpected PostgreSQL version: $version"
    }

    & (Join-Path $bin "initdb.exe") -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $opts = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin "pg_ctl.exe") -D $dataDir -l $logFile -o $opts start
    if ($LASTEXITCODE -ne 0) {
        throw "pg_ctl start failed."
    }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin "pg_isready.exe") -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) {
            $ready = $true
            break
        }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) {
        throw "Temporary PostgreSQL cluster readiness timeout."
    }

    $out = @(& (Join-Path $bin "psql.exe") -X -w -A -t -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $featureSql 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $out | ForEach-Object { Write-Host $_ }
        throw "pgtap functional SQL test failed."
    }

    $tap = $out -join [Environment]::NewLine
    if ($tap -notmatch "(?m)^1\.\.2\r?$" -or
        $tap -notmatch "(?m)^ok 1 - pgextwin positive\r?$" -or
        $tap -notmatch "(?m)^not ok 2 - pgextwin intentional failure\r?$") {
        throw "TAP positive/negative assertion check failed: $tap"
    }

    Write-Host "PASS: pgtap PG$PostgreSqlMajor functional SQL"
}
catch {
    if (Test-Path -LiteralPath $logFile) {
        Get-Content -LiteralPath $logFile -Tail 150 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        try {
            & (Join-Path $bin "pg_ctl.exe") -D $dataDir -m immediate stop | Out-Null
        }
        catch {
            Write-Warning "Stop: $_"
        }
    }
    if (Test-Path -LiteralPath $workRoot) {
        try {
            Remove-Item -LiteralPath $workRoot -Recurse -Force
        }
        catch {
            Write-Warning "Cleanup: $_"
        }
    }
}
