#Requires -Version 7.0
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
    throw "Unsupported PostgreSQL major for central pglogical smoke test: $PostgreSqlMajor (expected 15-19)."
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\extension.json") -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw "Missing packaging.sqlVersion in extension.json."
}

$bin = Join-Path $PgRoot "bin"
$pgConfig = Join-Path $bin "pg_config.exe"
$pgVersionText = (& $pgConfig --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersionText -notmatch ("^PostgreSQL\s+" + $PostgreSqlMajor + "[.\s]")) {
    throw "Wrong PostgreSQL distribution: $pgVersionText"
}

$initdb = Join-Path $bin "initdb.exe"
$pgCtl = Join-Path $bin "pg_ctl.exe"
$pgIsReady = Join-Path $bin "pg_isready.exe"
$psql = Join-Path $bin "psql.exe"
$createSubscriber = Join-Path $bin "pglogical_create_subscriber.exe"

if (-not (Test-Path -LiteralPath $createSubscriber -PathType Leaf)) {
    throw "Installed client executable was not found: $createSubscriber"
}

# Verify standalone client executable starts cleanly with zero missing DLLs.
$helpOutput = (& $createSubscriber --help 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $helpOutput -notmatch 'pglogical_create_subscriber') {
    throw "pglogical_create_subscriber.exe --help failed (exit=$LASTEXITCODE): $helpOutput"
}

$tempRoot = if ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$workRoot = Join-Path $tempRoot ("pglogical-pg$PostgreSqlMajor-smoke-" + [Guid]::NewGuid().ToString("N"))
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "server.log"
[void][IO.Directory]::CreateDirectory($workRoot)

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
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    Show-PostgresLog
    throw "Temporary PostgreSQL never became ready on port $PgPort."
}

function Invoke-PsqlScalar {
    param([string]$Sql)
    $out = (& $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -At -c $Sql 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "psql failed for SQL [$Sql]: $out"
    }
    return $out
}

$started = $false

try {
    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed with exit code $LASTEXITCODE."
    }

    $confPath = Join-Path $dataDir "postgresql.conf"
    $baseSettings = @(
        "shared_preload_libraries = 'pglogical'",
        "wal_level = logical",
        "max_worker_processes = 10",
        "max_replication_slots = 10",
        "max_wal_senders = 10"
    )
    Add-Content -Path $confPath -Value $baseSettings -Encoding ascii

    $serverOpts = "-p $PgPort -c listen_addresses=127.0.0.1"
    & $pgCtl -D $dataDir -l $logFile -o $serverOpts -w start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_ctl start failed with exit code $LASTEXITCODE."
    }
    $started = $true
    Wait-Postgres

    # On PostgreSQL minors with CVE-2026-6471 output_plugin_libraries whitelist,
    # whitelist pglogical_output and restart before creating logical slots.
    $hasWhitelist = Invoke-PsqlScalar "SELECT count(*) FROM pg_settings WHERE name = 'output_plugin_libraries';"
    if ($hasWhitelist -eq "1") {
        Add-Content -Path $confPath -Value "output_plugin_libraries = 'pgoutput, test_decoding, pglogical_output'" -Encoding ascii
        & $pgCtl -D $dataDir -l $logFile -o $serverOpts -w restart
        if ($LASTEXITCODE -ne 0) {
            Show-PostgresLog
            throw "pg_ctl restart after output_plugin_libraries update failed."
        }
        Wait-Postgres
    }

    [void](Invoke-PsqlScalar "CREATE EXTENSION pglogical;")
    $extVer = Invoke-PsqlScalar "SELECT extversion FROM pg_extension WHERE extname = 'pglogical';"
    if ($extVer -cne $expectedSqlVersion) {
        throw "Unexpected pglogical extversion: got '$extVer', expected '$expectedSqlVersion'."
    }

    $fnVer = Invoke-PsqlScalar "SELECT pglogical.pglogical_version();"
    if ($fnVer -cne $expectedSqlVersion) {
        throw "Unexpected pglogical.pglogical_version(): got '$fnVer', expected '$expectedSqlVersion'."
    }

    # Verify pglogical supervisor background worker is active.
    $supCount = "0"
    for ($i = 0; $i -lt 15; $i++) {
        $supCount = Invoke-PsqlScalar "SELECT count(*) FROM pg_stat_activity WHERE backend_type LIKE '%pglogical supervisor%';"
        if ([int]$supCount -ge 1) { break }
        Start-Sleep -Seconds 1
    }
    if ([int]$supCount -lt 1) {
        Show-PostgresLog
        throw "pglogical supervisor background worker did not start in pg_stat_activity."
    }

    # Verify pglogical_output logical decoding plugin loads and creates a slot.
    $slotName = Invoke-PsqlScalar "SELECT slot_name FROM pg_create_logical_replication_slot('pgextwin_smoke_slot', 'pglogical_output');"
    if ($slotName -cne "pgextwin_smoke_slot") {
        throw "Unexpected logical replication slot name: '$slotName'."
    }
    [void](Invoke-PsqlScalar "SELECT pg_drop_replication_slot('pgextwin_smoke_slot');")

    # Verify pglogical node lifecycle.
    $nodeId = Invoke-PsqlScalar "SELECT pglogical.create_node(node_name := 'pgextwin_smoke_node', dsn := 'host=127.0.0.1 port=$PgPort dbname=postgres user=postgres');"
    if ([string]::IsNullOrWhiteSpace($nodeId)) {
        throw "pglogical.create_node returned empty node id."
    }
    $dropped = Invoke-PsqlScalar "SELECT pglogical.drop_node(node_name := 'pgextwin_smoke_node');"
    if ($dropped -cne "t") {
        throw "pglogical.drop_node did not return 't': '$dropped'."
    }

    [void](Invoke-PsqlScalar "DROP EXTENSION pglogical;")

    Write-Host "pglogical $expectedSqlVersion smoke test passed on PostgreSQL $PostgreSqlMajor (supervisor worker active, pglogical_output slot verified, node lifecycle verified, pglogical_create_subscriber.exe verified)."
}
finally {
    if ($started) {
        & $pgCtl -D $dataDir -m immediate -w stop 2>$null | Out-Null
    }
    if (Test-Path -LiteralPath $workRoot) {
        try { Remove-Item -LiteralPath $workRoot -Recurse -Force }
        catch { Write-Warning "Failed to clean up smoke test directory '$workRoot': $_" }
    }
}
