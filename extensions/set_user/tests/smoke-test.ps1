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
    throw "Only PG15-19 are allowed; got $PostgreSqlMajor."
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw "Untrusted set_user version for functional test: $expectedVersion"
}

$bin = Join-Path $PgRoot "bin"
$pgConfig = Join-Path $bin "pg_config.exe"
$initdb = Join-Path $bin "initdb.exe"
$pgCtl = Join-Path $bin "pg_ctl.exe"
$pgIsReady = Join-Path $bin "pg_isready.exe"
$psql = Join-Path $bin "psql.exe"

$pgVersion = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$workRoot = Join-Path $tempRoot ("set_user-pg$PostgreSqlMajor-" + [Guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "server.log"
$testSql = Join-Path $workRoot "test.sql"
$outputFile = Join-Path $workRoot "output.txt"
$started = $false

New-Item -Path $workRoot -ItemType Directory -Force | Out-Null

function Show-PostgresLog {
    if (Test-Path -LiteralPath $logFile) {
        Write-Host "----- PostgreSQL log -----"
        Get-Content -LiteralPath $logFile -Tail 300
        Write-Host "--------------------------"
    }
}

function Wait-Postgres {
    for ($i = 0; $i -lt 45; $i++) {
        & $pgIsReady -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) {
            return
        }
        Start-Sleep -Seconds 2
    }

    Show-PostgresLog
    throw "Temporary PostgreSQL cluster did not become ready."
}

try {
    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=set_user"

    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL with set_user preloaded."
    }
    $started = $true

    Wait-Postgres

    $sqlBody = @'
\set ON_ERROR_STOP on
CREATE EXTENSION set_user;
DO $$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'set_user') IS DISTINCT FROM '@@EXPECTED_SET_USER_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong set_user extension version';
    END IF;
END $$;
CREATE ROLE pgextwin_setuser_target NOLOGIN;
SELECT set_user('pgextwin_setuser_target');
SELECT CASE
         WHEN current_user = 'pgextwin_setuser_target'
          AND session_user = 'postgres'
         THEN 'PGEXTWIN_TARGET_OK'
         ELSE 'PGEXTWIN_TARGET_BAD:' || current_user || ':' || session_user
       END;
SELECT reset_user();
SELECT CASE
         WHEN current_user = 'postgres'
          AND session_user = 'postgres'
         THEN 'PGEXTWIN_RESET_OK'
         ELSE 'PGEXTWIN_RESET_BAD:' || current_user || ':' || session_user
       END;
DROP ROLE pgextwin_setuser_target;
DROP EXTENSION set_user;
'@
    $sqlBody.Replace('@@EXPECTED_SET_USER_VERSION@@', $expectedVersion) |
        Set-Content -LiteralPath $testSql -Encoding utf8

    $output = (& $psql -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -At -f $testSql 2>&1)
    $exitCode = $LASTEXITCODE
    $output | Set-Content -LiteralPath $outputFile -Encoding utf8
    $outputText = $output -join [Environment]::NewLine

    if ($exitCode -ne 0) {
        Show-PostgresLog
        throw "set_user functional SQL failed. Output: $outputText"
    }

    if ($outputText -notmatch 'PGEXTWIN_TARGET_OK') {
        Show-PostgresLog
        throw "set_user did not transition current_user to the target role. Output: $outputText"
    }

    if ($outputText -notmatch 'PGEXTWIN_RESET_OK') {
        Show-PostgresLog
        throw "reset_user did not restore the original user. Output: $outputText"
    }

    Start-Sleep -Seconds 1

    $log = Get-Content -LiteralPath $logFile -Raw
    if ($log -notmatch 'Superuser Role postgres transitioning to Role pgextwin_setuser_target') {
        Show-PostgresLog
        throw "Expected set_user transition log entry was not found."
    }

    if ($log -notmatch 'Role pgextwin_setuser_target transitioning to Superuser Role postgres') {
        Show-PostgresLog
        throw "Expected reset_user transition log entry was not found."
    }

    Write-Host "PASS: PG$PostgreSqlMajor set_user $expectedVersion role transition, reset_user, and server log assertions"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        try { & $pgCtl -D $dataDir -m fast stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path -LiteralPath $workRoot) {
        try { Remove-Item -LiteralPath $workRoot -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
