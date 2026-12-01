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
$ErrorActionPreference = 'Stop'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw 'Only PG15-18 are allowed'
}

$bin = Join-Path $PgRoot 'bin'
$pgVersion = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pg_failover_slots-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_failover_slots" start
    if ($LASTEXITCODE -ne 0) { throw 'Preload startup failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    # The worker registers at consistent state and then sleeps on a
    # standalone primary (no primary connection is attempted unless the
    # server is in recovery). Poll pg_stat_activity until it appears.
    $workerSeen = $false
    for ($i = 0; $i -lt 30; $i++) {
        $count = (& (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -t -A -v ON_ERROR_STOP=1 `
            -c "SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'pg_failover_slots worker'").Trim()
        if ($LASTEXITCODE -ne 0) { throw 'pg_stat_activity query failed' }
        if ([int]$count -ge 1) { $workerSeen = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $workerSeen) { throw 'pg_failover_slots worker did not appear in pg_stat_activity' }

    $version = (& (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -t -A -v ON_ERROR_STOP=1 `
        -c "SELECT setting FROM pg_settings WHERE name = 'pg_failover_slots.version'").Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($version)) { throw 'pg_failover_slots.version GUC not visible' }
    Write-Host "pg_failover_slots.version GUC reports: $version"
    Write-Host "Note: upstream in-code version macro is 1.2.0 while the release is 1.2.1."

    $syncNames = (& (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -t -A -v ON_ERROR_STOP=1 `
        -c "SELECT setting FROM pg_settings WHERE name = 'pg_failover_slots.synchronize_slot_names'").Trim()
    # Pinned source boot value is the literal string 'name_like:%%' (the
    # README's 'name_like:%' is documentation shorthand; the C literal is
    # "name_like:%%" and the GUC reports it verbatim).
    if ($LASTEXITCODE -ne 0 -or $syncNames -ne 'name_like:%%') { throw "Unexpected synchronize_slot_names default: $syncNames" }

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -X -v ON_ERROR_STOP=1 `
        -c 'SET statement_timeout = 30000' `
        -c 'SELECT 1 AS server_alive'
    if ($LASTEXITCODE -ne 0) { throw 'pg_failover_slots SQL smoke failed' }

    $logText = Get-Content -LiteralPath $log -Raw
    if ($logText -notmatch 'starting pg_failover_slots replica worker') {
        throw 'Server log is missing the pg_failover_slots worker start line'
    }
    Write-Host "PASS: pg_failover_slots PG$PostgreSqlMajor functional smoke test"
}
catch {
    if (Test-Path -LiteralPath $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content -LiteralPath $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path -LiteralPath $root) {
        try { Remove-Item -LiteralPath $root -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
