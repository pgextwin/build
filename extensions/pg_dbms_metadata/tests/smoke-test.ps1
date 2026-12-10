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
    throw "Unsupported PostgreSQL major for pg_dbms_metadata: $PostgreSqlMajor"
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../extension.json") -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw "Missing packaging.sqlVersion in extension.json"
}

$initdb = Join-Path $PgRoot "bin\initdb.exe"
$pgCtl = Join-Path $PgRoot "bin\pg_ctl.exe"
$pgIsReady = Join-Path $PgRoot "bin\pg_isready.exe"
$psql = Join-Path $PgRoot "bin\psql.exe"

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$runId = [Guid]::NewGuid().ToString("N")
$workRoot = Join-Path $tempRoot "pg_dbms_metadata-pg$PostgreSqlMajor-$runId"
$dataDir = Join-Path $workRoot "data"
$logFile = Join-Path $workRoot "postgres.log"
$verifySql = Join-Path $workRoot "verify.sql"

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

$started = $false
try {
    & $initdb -D $dataDir -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) {
        throw "initdb failed."
    }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & $pgCtl -D $dataDir -l $logFile -o $serverOptions start
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "Failed to start PostgreSQL for pg_dbms_metadata smoke test."
    }
    $started = $true

    Wait-Postgres

    $sqlBody = @'
CREATE EXTENSION pg_dbms_metadata;

DO $test$
DECLARE
    ext_ver text;
    ext_schema text;
    ext_reloc boolean;
BEGIN
    SELECT e.extversion, n.nspname, e.extrelocatable
      INTO ext_ver, ext_schema, ext_reloc
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pg_dbms_metadata';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Expected pg_dbms_metadata version @@EXPECTED_SQL_VERSION@@, got %', ext_ver;
    END IF;
    IF ext_schema IS DISTINCT FROM 'dbms_metadata' THEN
        RAISE EXCEPTION 'Expected pg_dbms_metadata schema dbms_metadata, got %', ext_schema;
    END IF;
    IF ext_reloc IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'Expected pg_dbms_metadata relocatable=false, got %', ext_reloc;
    END IF;
END $test$;

CREATE SCHEMA smoke_meta;

CREATE TABLE smoke_meta.items (
    id serial PRIMARY KEY,
    code text NOT NULL UNIQUE,
    label text DEFAULT 'default'
);
COMMENT ON TABLE smoke_meta.items IS 'Smoke test table';
CREATE INDEX idx_items_label ON smoke_meta.items (label);

CREATE VIEW smoke_meta.items_view AS
SELECT id, code FROM smoke_meta.items;

CREATE FUNCTION smoke_meta.greet(name text) RETURNS text
LANGUAGE sql AS $$ SELECT 'hi ' || name $$;

CREATE ROLE smoke_meta_role;
CREATE ROLE smoke_meta_member;
GRANT smoke_meta_role TO smoke_meta_member;

DO $test$
DECLARE
    table_ddl text;
    table_ddl_term text;
    table_ddl_reset text;
    view_ddl text;
    func_ddl text;
    idx_ddl text;
    con_ddl text;
    role_ddl text;
BEGIN
    table_ddl := dbms_metadata.get_ddl('TABLE', 'items', 'smoke_meta');
    IF table_ddl IS NULL OR position('CREATE TABLE smoke_meta.items' IN table_ddl) = 0 THEN
        RAISE EXCEPTION 'Unexpected TABLE DDL: %', table_ddl;
    END IF;
    IF position('COMMENT ON TABLE smoke_meta.items' IN table_ddl) = 0 THEN
        RAISE EXCEPTION 'Expected table comment in DDL: %', table_ddl;
    END IF;

    CALL dbms_metadata.set_transform_param('SQLTERMINATOR', true);
    table_ddl_term := dbms_metadata.get_ddl('TABLE', 'items', 'smoke_meta');
    IF table_ddl_term IS NULL OR position(';' IN table_ddl_term) = 0 THEN
        RAISE EXCEPTION 'Expected SQLTERMINATOR semicolon in DDL: %', table_ddl_term;
    END IF;

    CALL dbms_metadata.set_transform_param('DEFAULT');
    table_ddl_reset := dbms_metadata.get_ddl('TABLE', 'items', 'smoke_meta');
    IF table_ddl_reset IS DISTINCT FROM table_ddl THEN
        RAISE EXCEPTION 'Expected set_transform_param(DEFAULT) to restore DDL';
    END IF;

    view_ddl := dbms_metadata.get_ddl('VIEW', 'items_view', 'smoke_meta');
    IF view_ddl IS NULL OR position('CREATE VIEW smoke_meta.items_view' IN view_ddl) = 0 THEN
        RAISE EXCEPTION 'Unexpected VIEW DDL: %', view_ddl;
    END IF;

    func_ddl := dbms_metadata.get_ddl('FUNCTION', 'greet', 'smoke_meta');
    IF func_ddl IS NULL OR position('CREATE OR REPLACE FUNCTION smoke_meta.greet' IN func_ddl) = 0 THEN
        RAISE EXCEPTION 'Unexpected FUNCTION DDL: %', func_ddl;
    END IF;

    idx_ddl := dbms_metadata.get_dependent_ddl('INDEX', 'items', 'smoke_meta');
    IF idx_ddl IS NULL OR position('idx_items_label' IN idx_ddl) = 0 THEN
        RAISE EXCEPTION 'Unexpected dependent INDEX DDL: %', idx_ddl;
    END IF;

    con_ddl := dbms_metadata.get_dependent_ddl('CONSTRAINT', 'items', 'smoke_meta');
    IF con_ddl IS NULL OR position('items_pkey' IN con_ddl) = 0 THEN
        RAISE EXCEPTION 'Unexpected dependent CONSTRAINT DDL: %', con_ddl;
    END IF;

    role_ddl := dbms_metadata.get_granted_ddl('ROLE_GRANT', 'smoke_meta_member');
    IF role_ddl IS NULL OR position('GRANT smoke_meta_role TO smoke_meta_member' IN role_ddl) = 0 THEN
        RAISE EXCEPTION 'Unexpected ROLE_GRANT DDL: %', role_ddl;
    END IF;
END $test$;

DROP ROLE smoke_meta_member;
DROP ROLE smoke_meta_role;
DROP SCHEMA smoke_meta CASCADE;
DROP EXTENSION pg_dbms_metadata;
'@
    $sqlBody.Replace("@@EXPECTED_SQL_VERSION@@", $expectedSqlVersion) |
        Set-Content -LiteralPath $verifySql -Encoding utf8NoBOM

    & $psql -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySql
    if ($LASTEXITCODE -ne 0) {
        Show-PostgresLog
        throw "pg_dbms_metadata functional smoke test failed on PG$PostgreSqlMajor."
    }

    Write-Host "PASS: pg_dbms_metadata PG$PostgreSqlMajor functional smoke test"
}
catch {
    Show-PostgresLog
    throw
}
finally {
    if ($started -or (Test-Path -LiteralPath (Join-Path $dataDir "postmaster.pid"))) {
        & $pgCtl -D $dataDir -m fast stop
    }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
