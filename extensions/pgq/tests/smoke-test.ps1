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

if ($PostgreSqlMajor -notin @(15, 16, 17, 18, 19)) {
    throw 'Only PG15-19 are allowed'
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedSqlVersion = [string]$config.packaging.sqlVersion
if ([string]::IsNullOrWhiteSpace($expectedSqlVersion)) {
    throw 'Untrusted pgq SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

function Wait-PgReady {
    param([string]$BinDir, [int]$Port)
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $BinDir 'pg_isready.exe') -h 127.0.0.1 -p $Port -q
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Seconds 2
    }
    throw 'Temporary PostgreSQL never became ready'
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pgq-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$verifySqlFile = Join-Path $root 'verify.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL startup failed' }
    $started = $true
    Wait-PgReady -BinDir $bin -Port $PgPort

    $verifyBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;

CREATE EXTENSION pgq;

DO $chk_ver$
DECLARE
    ext_ver text;
    ext_schema text;
    q_rc integer;
    c_rc integer;
    ev_id bigint;
    batch_id bigint;
    ev_cnt integer;
    ev_rec record;
    rot_rc integer;
BEGIN
    SELECT e.extversion, n.nspname
      INTO ext_ver, ext_schema
      FROM pg_extension e
      JOIN pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pgq';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pgq extension version: %', ext_ver;
    END IF;
    IF ext_schema IS DISTINCT FROM 'pg_catalog' THEN
        RAISE EXCEPTION 'Wrong pgq extension schema: %', ext_schema;
    END IF;

    -- Scenario 1: Queue lifecycle, pgq_lowlevel.dll (insert_event_raw), ticker, batch consumption, maintenance
    q_rc := pgq.create_queue('smoke_q');
    IF q_rc <> 1 THEN
        RAISE EXCEPTION 'pgq.create_queue returned %', q_rc;
    END IF;

    c_rc := pgq.register_consumer('smoke_q', 'smoke_c');
    IF c_rc <> 1 THEN
        RAISE EXCEPTION 'pgq.register_consumer returned %', c_rc;
    END IF;

    UPDATE pgq.queue
       SET queue_ticker_max_lag = '0',
           queue_ticker_idle_period = '0'
     WHERE queue_name = 'smoke_q';

    ev_id := pgq.insert_event('smoke_q', 'evt_type_1', 'payload_1', 'e1', 'e2', 'e3', 'e4');
    IF ev_id IS NULL OR ev_id <= 0 THEN
        RAISE EXCEPTION 'pgq.insert_event returned invalid id: %', ev_id;
    END IF;
END $chk_ver$;

-- pgq ticker only batches events from committed transactions, so the
-- insert above must commit before ticking (separate statements).
SELECT pgq.ticker('smoke_q');

DO $chk_batch$
DECLARE
    batch_id bigint;
    ev_cnt integer;
    ev_rec record;
    rot_rc integer;
BEGIN

    batch_id := pgq.next_batch('smoke_q', 'smoke_c');
    IF batch_id IS NULL THEN
        RAISE EXCEPTION 'pgq.next_batch returned NULL after ticker';
    END IF;

    SELECT count(*) INTO ev_cnt FROM pgq.get_batch_events(batch_id);
    IF ev_cnt <> 1 THEN
        RAISE EXCEPTION 'Expected 1 event in first batch, got %', ev_cnt;
    END IF;

    SELECT ev_type, ev_data, ev_extra1, ev_extra4
      INTO ev_rec
      FROM pgq.get_batch_events(batch_id);
    IF ev_rec.ev_type <> 'evt_type_1' OR ev_rec.ev_data <> 'payload_1' OR
       ev_rec.ev_extra1 <> 'e1' OR ev_rec.ev_extra4 <> 'e4' THEN
        RAISE EXCEPTION 'Unexpected event contents: %', ev_rec;
    END IF;

    IF pgq.finish_batch(batch_id) <> 1 THEN
        RAISE EXCEPTION 'pgq.finish_batch failed for batch %', batch_id;
    END IF;

    -- Verify maintenance functions (scheduled externally e.g. via pg_cron)
    UPDATE pgq.queue SET queue_rotation_period = '0 seconds' WHERE queue_name = 'smoke_q';
    rot_rc := pgq.maint_rotate_tables_step1('smoke_q');
    -- 0 means rotation is not due yet (fresh queue: queue_switch_step2
    -- is still NULL), 1 means tables were rotated. Both are valid.
    IF rot_rc NOT IN (0, 1) THEN
        RAISE EXCEPTION 'pgq.maint_rotate_tables_step1 returned %', rot_rc;
    END IF;
    PERFORM pgq.maint_rotate_tables_step2();
    PERFORM pgq.maint_retry_events();
END $chk_batch$;

-- Scenario 2: Trigger functions (pgq_triggers.dll: jsontriga, logutriga, sqltriga)
CREATE TABLE public.smoke_items (
    id serial PRIMARY KEY,
    name text NOT NULL
);

CREATE TRIGGER trg_json AFTER INSERT OR UPDATE OR DELETE ON public.smoke_items
    FOR EACH ROW EXECUTE PROCEDURE pgq.jsontriga('smoke_q');
CREATE TRIGGER trg_logu AFTER INSERT OR UPDATE OR DELETE ON public.smoke_items
    FOR EACH ROW EXECUTE PROCEDURE pgq.logutriga('smoke_q');
CREATE TRIGGER trg_sql AFTER INSERT OR UPDATE OR DELETE ON public.smoke_items
    FOR EACH ROW EXECUTE PROCEDURE pgq.sqltriga('smoke_q');

INSERT INTO public.smoke_items (name) VALUES ('alpha');
UPDATE public.smoke_items SET name = 'beta' WHERE id = 1;
DELETE FROM public.smoke_items WHERE id = 1;

SELECT pgq.ticker('smoke_q');

DO $chk_trig$
DECLARE
    batch_id bigint;
    ev_cnt integer;
BEGIN
    batch_id := pgq.next_batch('smoke_q', 'smoke_c');
    IF batch_id IS NULL THEN
        RAISE EXCEPTION 'Expected trigger batch, got NULL';
    END IF;

    SELECT count(*) INTO ev_cnt FROM pgq.get_batch_events(batch_id);
    IF ev_cnt <> 9 THEN
        RAISE EXCEPTION 'Expected 9 trigger events (3 triggers x 3 DML ops), got %', ev_cnt;
    END IF;

    IF pgq.finish_batch(batch_id) <> 1 THEN
        RAISE EXCEPTION 'pgq.finish_batch failed for trigger batch %', batch_id;
    END IF;

    IF pgq.unregister_consumer('smoke_q', 'smoke_c') <> 1 THEN
        RAISE EXCEPTION 'pgq.unregister_consumer failed';
    END IF;
    IF pgq.drop_queue('smoke_q') <> 1 THEN
        RAISE EXCEPTION 'pgq.drop_queue failed';
    END IF;
END $chk_trig$;

DROP TABLE public.smoke_items;
DROP EXTENSION pgq;
'@
    $verifyBody = $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion)
    [IO.File]::WriteAllText($verifySqlFile, $verifyBody, [Text.UTF8Encoding]::new($false))

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path -LiteralPath $log) {
            Write-Host '=== PostgreSQL server.log ==='
            Get-Content -LiteralPath $log | ForEach-Object { Write-Host $_ }
        }
        throw "pgq smoke test SQL failed with exit code $LASTEXITCODE"
    }

    Write-Host "pgq smoke test passed on PostgreSQL $PostgreSqlMajor (SQL $expectedSqlVersion)."
}
finally {
    if ($started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
