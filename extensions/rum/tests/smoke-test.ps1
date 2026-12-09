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
    throw 'Untrusted rum SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('rum-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o "-p $PgPort -c listen_addresses=127.0.0.1" start
    if ($LASTEXITCODE -ne 0) { throw 'pg_ctl start failed' }
    $started = $true

    $ready = $false
    for ($i = 0; $i -lt 45; $i++) {
        & (Join-Path $bin 'pg_isready.exe') -h 127.0.0.1 -p $PgPort -q
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'Temporary PostgreSQL never became ready' }

    $sqlBody = @'
\set ON_ERROR_STOP on
SET statement_timeout = 30000;
CREATE EXTENSION rum;

DO $chk$
DECLARE
    v_extversion text;
    v_am_exists boolean;
BEGIN
    SELECT extversion INTO v_extversion FROM pg_extension WHERE extname = 'rum';
    IF v_extversion IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong rum extension version: %', v_extversion;
    END IF;
    SELECT EXISTS(SELECT 1 FROM pg_am WHERE amname = 'rum' AND amtype = 'i') INTO v_am_exists;
    IF NOT v_am_exists THEN
        RAISE EXCEPTION 'RUM index access method was not registered in pg_am';
    END IF;
END
$chk$;

-- Scenario 1: Full-text search with rum_tsvector_ops, rum_tsvector_addon_ops, and rum_tsvector_hash_ops
CREATE TABLE rum_docs (
    id int PRIMARY KEY,
    body_tsv tsvector NOT NULL,
    created_at timestamp NOT NULL
);

INSERT INTO rum_docs (id, body_tsv, created_at) VALUES
    (1, to_tsvector('english', 'postgresql rum index fast full text search'), '2026-01-01 00:00:00'),
    (2, to_tsvector('english', 'postgresql rum index with distance ordering and ranking'), '2026-01-02 00:00:00'),
    (3, to_tsvector('english', 'windows packaging for postgresql extensions'), '2026-01-03 00:00:00'),
    (4, to_tsvector('english', 'rum rum rum repeated term highest relevance for search'), '2026-01-04 00:00:00');

CREATE INDEX rum_docs_tsv_idx ON rum_docs USING rum (body_tsv rum_tsvector_ops);
CREATE INDEX rum_docs_addon_idx ON rum_docs USING rum (body_tsv rum_tsvector_addon_ops, created_at)
    WITH (attach = 'created_at', to = 'body_tsv');
CREATE INDEX rum_docs_hash_idx ON rum_docs USING rum (body_tsv rum_tsvector_hash_ops);

SET enable_seqscan = off;

DO $chk$
DECLARE
    v_count int;
    v_first_id int;
BEGIN
    SELECT count(*) INTO v_count
    FROM rum_docs
    WHERE body_tsv @@ to_tsquery('english', 'rum & postgresql');
    IF v_count <> 2 THEN
        RAISE EXCEPTION 'Expected 2 matching rows for rum & postgresql, got %', v_count;
    END IF;

    SELECT id INTO v_first_id
    FROM rum_docs
    WHERE body_tsv @@ to_tsquery('english', 'rum')
    ORDER BY body_tsv <=> to_tsquery('english', 'rum')
    LIMIT 1;
    IF v_first_id IS NULL THEN
        RAISE EXCEPTION 'Distance-ordered RUM query returned no rows';
    END IF;

    -- Verify timestamp-ordered addon query
    SELECT id INTO v_first_id
    FROM rum_docs
    WHERE body_tsv @@ to_tsquery('english', 'postgresql')
    ORDER BY created_at <=> '2026-01-03 00:00:00'::timestamp
    LIMIT 1;
    IF v_first_id <> 3 THEN
        RAISE EXCEPTION 'Expected id=3 closest to 2026-01-03, got %', v_first_id;
    END IF;
END
$chk$;

-- Verify planner uses RUM index scan
DO $chk$
DECLARE
    v_plan text;
BEGIN
    EXECUTE $q$EXPLAIN (COSTS OFF) SELECT id FROM rum_docs WHERE body_tsv @@ to_tsquery('english', 'rum') ORDER BY body_tsv <=> to_tsquery('english', 'rum')$q$
    INTO v_plan;
    IF v_plan NOT LIKE '%Index Scan using rum_docs%' AND v_plan NOT LIKE '%Bitmap Index Scan%' THEN
        RAISE EXCEPTION 'Expected RUM index scan in plan, got: %', v_plan;
    END IF;
END
$chk$;

-- Scenario 2: B-tree operator classes (int4, timestamp, text), anyarray, inverse tsquery, and VACUUM
CREATE TABLE rum_scalars (
    id int PRIMARY KEY,
    val int4 NOT NULL,
    ts timestamp NOT NULL,
    label text NOT NULL,
    tags int4[] NOT NULL
);

INSERT INTO rum_scalars (id, val, ts, label, tags) VALUES
    (1, 10, '2026-05-01 10:00:00', 'alpha', ARRAY[1, 2, 3]),
    (2, 20, '2026-05-02 10:00:00', 'beta',  ARRAY[2, 3, 4]),
    (3, 30, '2026-05-03 10:00:00', 'gamma', ARRAY[4, 5, 6]);

CREATE INDEX rum_scalars_val_idx ON rum_scalars USING rum (val rum_int4_ops);
CREATE INDEX rum_scalars_ts_idx ON rum_scalars USING rum (ts rum_timestamp_ops);
CREATE INDEX rum_scalars_label_idx ON rum_scalars USING rum (label rum_text_ops);
CREATE INDEX rum_scalars_tags_idx ON rum_scalars USING rum (tags rum_anyarray_ops);

CREATE TABLE rum_queries (
    id int PRIMARY KEY,
    q tsquery NOT NULL
);
INSERT INTO rum_queries (id, q) VALUES
    (1, to_tsquery('english', 'postgresql & rum')),
    (2, to_tsquery('english', 'windows & extension'));
CREATE INDEX rum_queries_idx ON rum_queries USING rum (q rum_tsquery_ops);

DO $chk$
DECLARE
    v_id int;
    v_cnt int;
BEGIN
    SELECT id INTO v_id FROM rum_scalars ORDER BY val <=> 22 LIMIT 1;
    IF v_id <> 2 THEN
        RAISE EXCEPTION 'Expected id=2 closest to val=22, got %', v_id;
    END IF;

    SELECT count(*) INTO v_cnt FROM rum_scalars WHERE label = 'beta';
    IF v_cnt <> 1 THEN
        RAISE EXCEPTION 'Expected 1 row for label=beta, got %', v_cnt;
    END IF;

    SELECT count(*) INTO v_cnt FROM rum_scalars WHERE tags @> ARRAY[2, 3];
    IF v_cnt <> 2 THEN
        RAISE EXCEPTION 'Expected 2 rows for tags @> {2,3}, got %', v_cnt;
    END IF;

    SELECT id INTO v_id FROM rum_queries WHERE to_tsvector('english', 'postgresql rum index') @@ q LIMIT 1;
    IF v_id <> 1 THEN
        RAISE EXCEPTION 'Expected inverse tsquery match id=1, got %', v_id;
    END IF;
END
$chk$;

-- Exercise UPDATE, DELETE, and VACUUM on RUM indexes
UPDATE rum_docs SET body_tsv = to_tsvector('english', 'updated postgresql rum entry') WHERE id = 1;
DELETE FROM rum_docs WHERE id = 4;
VACUUM rum_docs;
VACUUM rum_scalars;

DO $chk$
DECLARE
    v_cnt int;
BEGIN
    SELECT count(*) INTO v_cnt FROM rum_docs WHERE body_tsv @@ to_tsquery('english', 'updated & rum');
    IF v_cnt <> 1 THEN
        RAISE EXCEPTION 'Expected 1 row after UPDATE/VACUUM, got %', v_cnt;
    END IF;
    SELECT count(*) INTO v_cnt FROM rum_docs WHERE body_tsv @@ to_tsquery('english', 'repeated');
    IF v_cnt <> 0 THEN
        RAISE EXCEPTION 'Deleted row still matched after DELETE/VACUUM: %', v_cnt;
    END IF;
END
$chk$;

DROP TABLE rum_queries;
DROP TABLE rum_scalars;
DROP TABLE rum_docs;
DROP EXTENSION rum;
'@
    $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'rum SQL smoke failed' }
    Write-Host "PASS: rum PG$PostgreSqlMajor functional smoke test"
}
catch {
    if (Test-Path $log) {
        Write-Host '----- PostgreSQL test log -----'
        Get-Content $log -Tail 250 | ForEach-Object { Write-Host $_ }
    }
    throw
}
finally {
    if ($started -or (Test-Path (Join-Path $data 'postmaster.pid'))) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m immediate stop | Out-Null }
        catch { Write-Warning "Failed to stop temporary PostgreSQL: $_" }
    }
    if (Test-Path $root) {
        try { Remove-Item $root -Recurse -Force }
        catch { Write-Warning "Failed to remove temporary PostgreSQL data: $_" }
    }
}
