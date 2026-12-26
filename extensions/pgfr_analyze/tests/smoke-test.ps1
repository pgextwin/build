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

# Standalone runs must not bypass the integrated dependency hold.
throw 'DEPENDENCY_RUNTIME_HOLD: this smoke test requires a reviewed private bridge.'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major for pgfr_analyze: $PostgreSqlMajor"
}

$declarationPath = Join-Path (Split-Path -Parent $PSScriptRoot) "extension.json"
$declaration = Get-Content -LiteralPath $declarationPath -Raw | ConvertFrom-Json
$expectedCommit = [string]$declaration.upstream.commit
$sqlVersion = [string]$declaration.packaging.sqlVersion

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "pgfr_analyze-pg$PostgreSqlMajor-$runId"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$regressionSql = Join-Path $workRoot "regression.sql"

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
        if ($LASTEXITCODE -eq 0) {
            return
        }
        Start-Sleep -Seconds 2
    }
    Show-PostgresLog
    throw "Temporary PostgreSQL cluster did not become ready."
}

function Resolve-PinnedUpstreamDir {
    param([string]$ExpectedSha)
    $extensionDir = Split-Path -Parent $PSScriptRoot
    $candidates = @(
        (Join-Path $extensionDir "..\..\upstream"),
        (Join-Path $extensionDir "..\..\..\upstream")
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            $resolved = (Resolve-Path -LiteralPath $candidate).Path
            $head = (& git -C $resolved rev-parse HEAD 2>$null).Trim().ToLowerInvariant()
            if ($LASTEXITCODE -eq 0 -and $head -ceq $ExpectedSha) {
                return $resolved
            }
        }
    }
    throw "Could not locate pinned upstream checkout at commit $ExpectedSha for staging pgfr_record."
}

$installedDepFiles = [Collections.Generic.List[string]]::new()
$started = $false

try {
    # Stage only the same-PG immutable pg_cron original fetched and validated by the workflow.
    . (Join-Path $PSScriptRoot "../../../scripts/pgfr-cron-smoke.ps1")
    Install-PgfrLockedCron -PgRoot $PgRoot -PostgreSqlMajor $PostgreSqlMajor -InstalledFiles $installedDepFiles
    $shareExtDir = Join-Path $PgRoot "share/extension"

    # 2. Stage pgfr_record temporarily from the same commit-verified upstream checkout.
    $upstreamDir = Resolve-PinnedUpstreamDir -ExpectedSha $expectedCommit
    $recordSourceDir = Join-Path $upstreamDir "pgfr_record"
    $recordControlSrc = Join-Path $recordSourceDir "extension.control"
    $recordInstallSrc = Join-Path $recordSourceDir "install.sql"
    $utf8NoBom = [Text.UTF8Encoding]::new($false)

    $recordControlText = [regex]::Replace(
        [IO.File]::ReadAllText($recordControlSrc, $utf8NoBom).Replace("`r`n", "`n"),
        "(?m)^default_version\s*=\s*'0\.0\.0'\s*$",
        "default_version = '$sqlVersion'"
    )

    $sb = [Text.StringBuilder]::new()
    [void]$sb.AppendLine("-- Temporary pgfr_record $sqlVersion staged for pgfr_analyze smoke test")
    foreach ($line in [IO.File]::ReadAllLines($recordInstallSrc, $utf8NoBom)) {
        if ($line -match '^\s*\\ir\s+(\S+)\s*$') {
            $relPath = $Matches[1]
            $fragmentPath = Join-Path $recordSourceDir ($relPath -replace '/', [IO.Path]::DirectorySeparatorChar)
            if (-not (Test-Path -LiteralPath $fragmentPath)) {
                throw "Missing pgfr_record SQL fragment: $fragmentPath"
            }
            [void]$sb.AppendLine([IO.File]::ReadAllText($fragmentPath, $utf8NoBom).Replace("`r`n", "`n"))
        }
        elseif ($line -match '^\s*\\') {
            throw "Unhandled psql metacommand in ${recordInstallSrc}: $line"
        }
        else {
            [void]$sb.AppendLine($line)
        }
    }

    $recordControlDest = Join-Path $shareExtDir "pgfr_record.control"
    $recordSqlDest = Join-Path $shareExtDir "pgfr_record--$sqlVersion.sql"
    if ((Test-Path -LiteralPath $recordControlDest) -or (Test-Path -LiteralPath $recordSqlDest)) {
        throw "Unexpected pre-existing pgfr_record dependency in disposable PG installation."
    }
    [IO.File]::WriteAllText($recordControlDest, $recordControlText, $utf8NoBom)
    $installedDepFiles.Add($recordControlDest)
    [IO.File]::WriteAllText($recordSqlDest, $sb.ToString().Replace("`r`n", "`n"), $utf8NoBom)
    $installedDepFiles.Add($recordSqlDest)

    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed with exit code $LASTEXITCODE"
    }

    $pgOpts = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_cron,pg_stat_statements -c cron.database_name=postgres -c cron.use_background_workers=on -c max_worker_processes=20"
    & $pgCtl -D $dataDir -l $logFile -o $pgOpts -w start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_ctl start failed with exit code $LASTEXITCODE"
    }
    $started = $true
    Wait-Postgres

    $sql = @'
\set ON_ERROR_STOP on

CREATE EXTENSION pg_cron;
CREATE EXTENSION pg_stat_statements;
CREATE EXTENSION pgfr_record;
CREATE EXTENSION pgfr_analyze;

DO $$
DECLARE
    v_record_ver text;
    v_analyze_ver text;
    v_preflight_rows integer;
    v_summary_rows integer;
    v_perf_rows integer;
    v_anomaly_rows integer;
BEGIN
    SELECT extversion INTO v_record_ver
    FROM pg_extension
    WHERE extname = 'pgfr_record';

    IF v_record_ver IS DISTINCT FROM '2.32.1' THEN
        RAISE EXCEPTION 'Expected pgfr_record extversion 2.32.1, got %', v_record_ver;
    END IF;

    SELECT extversion INTO v_analyze_ver
    FROM pg_extension
    WHERE extname = 'pgfr_analyze';

    IF v_analyze_ver IS DISTINCT FROM '2.32.1' THEN
        RAISE EXCEPTION 'Expected pgfr_analyze extversion 2.32.1, got %', v_analyze_ver;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'pgfr_analyze') THEN
        RAISE EXCEPTION 'Expected schema pgfr_analyze to exist';
    END IF;

    PERFORM pgfr_record.snapshot();

    SELECT count(*) INTO v_preflight_rows FROM pgfr_analyze.preflight_check();
    IF v_preflight_rows < 1 THEN
        RAISE EXCEPTION 'Expected pgfr_analyze.preflight_check() to return rows, got %', v_preflight_rows;
    END IF;

    SELECT count(*) INTO v_summary_rows
    FROM pgfr_analyze.summary_report(now() - interval '1 hour', now());
    IF v_summary_rows < 1 THEN
        RAISE EXCEPTION 'Expected pgfr_analyze.summary_report() to return rows, got %', v_summary_rows;
    END IF;

    SELECT count(*) INTO v_perf_rows
    FROM pgfr_analyze.performance_report(interval '1 hour');
    IF v_perf_rows < 1 THEN
        RAISE EXCEPTION 'Expected pgfr_analyze.performance_report() to return rows, got %', v_perf_rows;
    END IF;

    SELECT count(*) INTO v_anomaly_rows
    FROM pgfr_analyze.anomaly_report(now() - interval '1 hour', now());

    PERFORM pgfr_record.disable();
END;
$$;

DROP EXTENSION pgfr_analyze;
DROP EXTENSION pgfr_record;
DROP EXTENSION pg_stat_statements;
DROP EXTENSION pg_cron;
'@

    [IO.File]::WriteAllText($regressionSql, $sql, $utf8NoBom)

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $regressionSql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pgfr_analyze smoke test SQL failed with exit code $LASTEXITCODE"
    }

    Write-Host "pgfr_analyze smoke test passed for PostgreSQL $PostgreSqlMajor"
}
finally {
    if ($started) {
        try {
            & $pgCtl -D $dataDir -m immediate -w stop | Out-Null
        }
        catch {
            Write-Warning "Failed to stop temporary PostgreSQL cluster cleanly: $_"
        }
    }
    foreach ($installedFile in $installedDepFiles) {
        if (Test-Path -LiteralPath $installedFile) {
            Remove-Item -LiteralPath $installedFile -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
