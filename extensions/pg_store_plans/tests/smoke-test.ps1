#Requires -Version 5.1

<#
.SYNOPSIS
    Smoke test for pg_store_plans 1.10 on Windows (x64).

.DESCRIPTION
    Starts a temporary PostgreSQL instance with pg_store_plans in
    shared_preload_libraries and compute_query_id=on, creates the
    extension, runs a real statement, and asserts that pg_store_plans
    recorded the statement together with its plan. Supported majors are
    15-18; PG19 is out of scope (upstream PR #58 is unmerged).

.PARAMETER PostgreSqlMajor
    PostgreSQL major version under test (15, 16, 17 or 18).

.PARAMETER PgRoot
    PostgreSQL installation root (contains bin\initdb.exe, bin\pg_ctl.exe, bin\psql.exe).

.PARAMETER PgPort
    TCP port for the temporary PostgreSQL instance, assigned by the
    central CI caller.

.PARAMETER WorkRoot
    Optional working directory for the temporary cluster. Defaults to a
    temp directory named pg_store_plans-smoke-<major>.
#>
param(
    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor,

    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [int]$PgPort,

    [Parameter(Mandatory = $false)]
    [string]$WorkRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PostgreSqlMajor -notin @(15, 16, 17, 18)) {
    throw "Unsupported PostgreSQL major: $PostgreSqlMajor (supported: 15, 16, 17, 18)"
}

$TestsRoot = $PSScriptRoot
$ExtensionRoot = Split-Path -Parent $TestsRoot
$Extension = Get-Content -LiteralPath (Join-Path $ExtensionRoot 'extension.json') -Raw | ConvertFrom-Json
$SqlVersion = $Extension.packaging.sqlVersion

$PgBin = Join-Path $PgRoot 'bin'
$InitDb = Join-Path $PgBin 'initdb.exe'
$PgCtl = Join-Path $PgBin 'pg_ctl.exe'
$Psql = Join-Path $PgBin 'psql.exe'
foreach ($Tool in @($InitDb, $PgCtl, $Psql)) {
    if (-not (Test-Path -LiteralPath $Tool)) {
        throw "Required PostgreSQL tool not found: $Tool"
    }
}

# $PgPort is assigned by the central CI caller. It may fall inside the
# default Windows dynamic TCP port range (49152-65535) and be excluded on
# hosted CI images; select a deterministic port outside that range for
# this isolated smoke cluster only.
if ($PgPort -ge 49152 -and $PgPort -le 65535) {
    Write-Host "Using smoke-test-only port 15432 instead of dynamic-range port $PgPort."
    $PgPort = 15432
}

if ([string]::IsNullOrWhiteSpace($WorkRoot)) {
    $WorkDir = Join-Path ([IO.Path]::GetTempPath()) "pg_store_plans-smoke-$PostgreSqlMajor"
} else {
    $WorkDir = $WorkRoot
}
$DataDir = Join-Path $WorkDir 'data'
$LogFile = Join-Path $WorkDir 'server.log'
$FeatureSqlPath = Join-Path $WorkDir 'test-feature.sql'

function Invoke-PsqlQuery {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Query
    )
    $output = & $Psql -X -t -A -U postgres -h 127.0.0.1 -p $PgPort -d postgres -c $Query 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "psql failed for query '$Query': $output"
    }
    return ($output | Out-String).Trim()
}

$ServerStarted = $false
try {
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

    $FeatureSql = @'
SET client_min_messages TO WARNING;
SELECT current_setting('shared_preload_libraries') LIKE '%pg_store_plans%' AS shared_preload_libraries_has_pg_store_plans;
SELECT current_setting('compute_query_id') = 'on' AS compute_query_id_on;
CREATE EXTENSION pg_store_plans;
SELECT extversion FROM pg_extension WHERE extname = 'pg_store_plans';
SELECT pg_store_plans_reset();
CREATE TABLE public.pgextwin_plan_probe (i int, t text);
INSERT INTO public.pgextwin_plan_probe SELECT i, 'text ' || i FROM generate_series(1, 1000) i;
ANALYZE public.pgextwin_plan_probe;
SELECT count(*) FROM public.pgextwin_plan_probe WHERE i = 17;
SELECT count(*) AS matching_calls FROM pg_store_plans WHERE calls > 0 AND plan IS NOT NULL AND plan LIKE '%pgextwin_plan_probe%';
DROP TABLE public.pgextwin_plan_probe;
'@
    Set-Content -LiteralPath $FeatureSqlPath -Value $FeatureSql -Encoding utf8NoBOM

    & $InitDb -D $DataDir -A trust -U postgres -E UTF8 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed with exit code $LASTEXITCODE"
    }

    & $PgCtl -D $DataDir -o "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_store_plans -c compute_query_id=on" -l $LogFile start
    if ($LASTEXITCODE -ne 0) {
        throw "pg_ctl start failed with exit code $LASTEXITCODE"
    }
    $ServerStarted = $true

    $Ready = $false
    for ($attempt = 1; $attempt -le 30; $attempt++) {
        try {
            $probe = Invoke-PsqlQuery -Query 'SELECT 1;'
            if ($probe -eq '1') {
                $Ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $Ready) {
        throw "Temporary PostgreSQL $PostgreSqlMajor did not become ready on port $PgPort"
    }

    $PreloadCheck = Invoke-PsqlQuery -Query "SELECT current_setting('shared_preload_libraries') LIKE '%pg_store_plans%';"
    if ($PreloadCheck -ne 't') {
        throw "shared_preload_libraries does not contain pg_store_plans: $PreloadCheck"
    }

    $PsqlArgs = @('-X', '-U', 'postgres', '-h', '127.0.0.1', '-p', "$PgPort", '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-f', $FeatureSqlPath)
    & $Psql @PsqlArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Feature SQL failed with exit code $LASTEXITCODE"
    }

    $ExtVersion = Invoke-PsqlQuery -Query "SELECT extversion FROM pg_extension WHERE extname = 'pg_store_plans';"
    if ($ExtVersion -ne $SqlVersion) {
        throw "Unexpected pg_store_plans extversion: $ExtVersion (expected $SqlVersion)"
    }

    $MatchingCalls = Invoke-PsqlQuery -Query "SELECT count(*) FROM pg_store_plans WHERE calls > 0 AND plan IS NOT NULL AND plan LIKE '%pgextwin_plan_probe%';"
    if ([int]$MatchingCalls -lt 1) {
        throw "pg_store_plans recorded no plan for the probe statement (matching calls: $MatchingCalls)"
    }

    Write-Host "pg_store_plans $SqlVersion smoke test passed on PostgreSQL $PostgreSqlMajor (matching calls: $MatchingCalls)"
} finally {
    if ($ServerStarted) {
        & $PgCtl -D $DataDir stop -m fast | Out-Null
    }
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
