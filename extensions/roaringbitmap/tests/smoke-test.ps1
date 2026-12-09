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
    throw 'Untrusted roaringbitmap SQL version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$version = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $version -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $version"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('roaringbitmap-smoke-' + [Guid]::NewGuid().ToString('N'))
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
CREATE EXTENSION roaringbitmap;

DO $smoke$
DECLARE
    ext_ver text;
    b1 roaringbitmap;
    b2 roaringbitmap;
    b_or roaringbitmap;
    b_and roaringbitmap;
    b_agg roaringbitmap;
    b64_1 roaringbitmap64;
    b64_2 roaringbitmap64;
    b64_or roaringbitmap64;
    b64_agg roaringbitmap64;
    txt text;
    grp_cnt int;
    opclass_cnt int;
    typanalyze_proc text;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'roaringbitmap';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong roaringbitmap extension version: %', ext_ver;
    END IF;

    -- 32-bit roaringbitmap construction & set operations
    b1 := rb_build(ARRAY[1, 2, 3, 4, 5]);
    b2 := rb_build(ARRAY[4, 5, 6, 7]);
    b_or := rb_or(b1, b2);
    b_and := rb_and(b1, b2);

    IF rb_cardinality(b_or) <> 7 THEN
        RAISE EXCEPTION 'Expected rb_or cardinality 7, got %', rb_cardinality(b_or);
    END IF;
    IF rb_cardinality(b_and) <> 2 THEN
        RAISE EXCEPTION 'Expected rb_and cardinality 2, got %', rb_cardinality(b_and);
    END IF;
    IF rb_to_array(rb_andnot(b1, b2)) IS DISTINCT FROM ARRAY[1, 2, 3] THEN
        RAISE EXCEPTION 'Unexpected rb_andnot result: %', rb_to_array(rb_andnot(b1, b2));
    END IF;
    IF rb_cardinality(rb_xor(b1, b2)) <> 5 THEN
        RAISE EXCEPTION 'Expected rb_xor cardinality 5, got %', rb_cardinality(rb_xor(b1, b2));
    END IF;
    IF rb_min(b1) <> 1 OR rb_max(b1) <> 5 OR rb_rank(b1, 3) <> 3 OR rb_index(b1, 4) <> 3 THEN
        RAISE EXCEPTION 'Unexpected min/max/rank/index on b1';
    END IF;
    IF NOT rb_contains(b_or, b1) OR NOT rb_containedby(b_and, b2) THEN
        RAISE EXCEPTION 'Containment check failed for 32-bit roaringbitmap';
    END IF;
    IF rb_to_array(rb_range(b_or, 2, 5)) IS DISTINCT FROM ARRAY[2, 3, 4] THEN
        RAISE EXCEPTION 'Unexpected rb_range result: %', rb_to_array(rb_range(b_or, 2, 5));
    END IF;

    -- 32-bit aggregates
    SELECT rb_build_agg(v) INTO b_agg FROM generate_series(10, 14) AS v;
    IF rb_cardinality(b_agg) <> 5 THEN
        RAISE EXCEPTION 'Expected rb_build_agg cardinality 5, got %', rb_cardinality(b_agg);
    END IF;
    SELECT rb_or_agg(b) INTO b_agg FROM (VALUES (b1), (b2)) AS t(b);
    IF rb_cardinality(b_agg) <> 7 THEN
        RAISE EXCEPTION 'Expected rb_or_agg cardinality 7, got %', rb_cardinality(b_agg);
    END IF;
    SELECT rb_and_agg(b) INTO b_agg FROM (VALUES (b1), (b2)) AS t(b);
    IF rb_cardinality(b_agg) <> 2 THEN
        RAISE EXCEPTION 'Expected rb_and_agg cardinality 2, got %', rb_cardinality(b_agg);
    END IF;

    -- 32-bit rb_group_elements_by_source
    SELECT count(*) INTO grp_cnt
    FROM rb_group_elements_by_source(ARRAY[b1, b2]);
    IF grp_cnt <> 3 THEN
        RAISE EXCEPTION 'Expected 3 groups from rb_group_elements_by_source, got %', grp_cnt;
    END IF;

    -- GUC roaringbitmap.output_format
    PERFORM set_config('roaringbitmap.output_format', 'array', true);
    txt := rb_build(ARRAY[1, 3, 5])::text;
    IF txt IS DISTINCT FROM '{1,3,5}' THEN
        RAISE EXCEPTION 'Unexpected array output format: %', txt;
    END IF;
    PERFORM set_config('roaringbitmap.output_format', 'bytea', true);

    -- 64-bit roaringbitmap64 operations, aggregates, group_by_source, and conversion
    b64_1 := rb64_build(ARRAY[1::bigint, 5000000000::bigint, 9000000000::bigint]);
    b64_2 := rb64_build(ARRAY[5000000000::bigint, 12000000000::bigint]);
    b64_or := rb64_or(b64_1, b64_2);
    IF rb64_cardinality(b64_or) <> 4 THEN
        RAISE EXCEPTION 'Expected rb64_or cardinality 4, got %', rb64_cardinality(b64_or);
    END IF;
    IF rb64_cardinality(rb64_and(b64_1, b64_2)) <> 1 THEN
        RAISE EXCEPTION 'Expected rb64_and cardinality 1, got %', rb64_cardinality(rb64_and(b64_1, b64_2));
    END IF;
    IF rb64_min(b64_1) <> 1 OR rb64_max(b64_or) <> 12000000000 THEN
        RAISE EXCEPTION 'Unexpected rb64 min/max';
    END IF;
    SELECT rb64_build_agg(v) INTO b64_agg
    FROM (VALUES (10000000001::bigint), (10000000002::bigint), (10000000003::bigint)) AS t(v);
    IF rb64_cardinality(b64_agg) <> 3 THEN
        RAISE EXCEPTION 'Expected rb64_build_agg cardinality 3, got %', rb64_cardinality(b64_agg);
    END IF;
    SELECT rb64_or_agg(b) INTO b64_agg FROM (VALUES (b64_1), (b64_2)) AS t(b);
    IF rb64_cardinality(b64_agg) <> 4 THEN
        RAISE EXCEPTION 'Expected rb64_or_agg cardinality 4, got %', rb64_cardinality(b64_agg);
    END IF;
    SELECT count(*) INTO grp_cnt
    FROM rb64_group_elements_by_source(ARRAY[b64_1, b64_2]);
    IF grp_cnt <> 3 THEN
        RAISE EXCEPTION 'Expected 3 groups from rb64_group_elements_by_source, got %', grp_cnt;
    END IF;
    IF rb_to_array(rb64_to_roaringbitmap(rb64_from_roaringbitmap(b1))) IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5] THEN
        RAISE EXCEPTION '32-bit <-> 64-bit roundtrip conversion failed';
    END IF;

    -- Operator classes & typanalyze verification
    SELECT count(*) INTO opclass_cnt
    FROM pg_opclass
    WHERE opcintype IN ('roaringbitmap'::regtype, 'roaringbitmap64'::regtype);
    IF opclass_cnt < 6 THEN
        RAISE EXCEPTION 'Expected at least 6 opclasses for roaringbitmap/roaringbitmap64, got %', opclass_cnt;
    END IF;

    SELECT typanalyze::regproc::text INTO typanalyze_proc
    FROM pg_type
    WHERE typname = 'roaringbitmap';
    IF typanalyze_proc IS DISTINCT FROM 'rb_typanalyze' THEN
        RAISE EXCEPTION 'Expected rb_typanalyze, got %', typanalyze_proc;
    END IF;
END;
$smoke$;

-- Exercise btree / hash / gin indexes and ANALYZE (rb_typanalyze / rb64_typanalyze)
CREATE TABLE rb_smoke_t (id int, rb roaringbitmap, rb64 roaringbitmap64);
INSERT INTO rb_smoke_t
SELECT g,
       rb_build(ARRAY[g, g + 1, g + 2]),
       rb64_build(ARRAY[g::bigint, 5000000000::bigint + g])
FROM generate_series(1, 50) AS g;
CREATE INDEX rb_smoke_gin_idx ON rb_smoke_t USING gin (rb);
CREATE INDEX rb_smoke_btree_idx ON rb_smoke_t USING btree (rb);
CREATE INDEX rb_smoke_hash_idx ON rb_smoke_t USING hash (rb);
CREATE INDEX rb64_smoke_gin_idx ON rb_smoke_t USING gin (rb64);
ANALYZE rb_smoke_t;

DO $idx$
DECLARE
    cnt int;
BEGIN
    SELECT count(*) INTO cnt FROM rb_smoke_t WHERE rb @> rb_build(ARRAY[10, 11]);
    IF cnt < 1 THEN
        RAISE EXCEPTION 'Expected at least 1 matching row for 32-bit GIN containment query, got %', cnt;
    END IF;
    SELECT count(*) INTO cnt FROM rb_smoke_t WHERE rb64 @> rb64_build(ARRAY[5000000010::bigint]);
    IF cnt <> 1 THEN
        RAISE EXCEPTION 'Expected 1 matching row for 64-bit GIN containment query, got %', cnt;
    END IF;
END;
$idx$;

DROP TABLE rb_smoke_t;

-- Exercise 1.2 -> 1.3 upgrade path
DROP EXTENSION roaringbitmap;
CREATE EXTENSION roaringbitmap VERSION '1.2';
ALTER EXTENSION roaringbitmap UPDATE TO '1.3';

DO $upg$
DECLARE
    ext_ver text;
    opclass_cnt int;
    typanalyze_proc text;
BEGIN
    SELECT extversion INTO ext_ver FROM pg_extension WHERE extname = 'roaringbitmap';
    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong roaringbitmap version after 1.2->1.3 upgrade: %', ext_ver;
    END IF;
    SELECT count(*) INTO opclass_cnt
    FROM pg_opclass
    WHERE opcintype IN ('roaringbitmap'::regtype, 'roaringbitmap64'::regtype);
    IF opclass_cnt < 6 THEN
        RAISE EXCEPTION 'Expected opclasses after 1.2->1.3 upgrade, got %', opclass_cnt;
    END IF;
    SELECT typanalyze::regproc::text INTO typanalyze_proc
    FROM pg_type
    WHERE typname = 'roaringbitmap64';
    IF typanalyze_proc IS DISTINCT FROM 'rb64_typanalyze' THEN
        RAISE EXCEPTION 'Expected rb64_typanalyze after upgrade, got %', typanalyze_proc;
    END IF;
END;
$upg$;

DROP EXTENSION roaringbitmap;
'@
    $sqlBody = $sqlBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion)
    [IO.File]::WriteAllText($sqlFile, $sqlBody, [Text.Encoding]::UTF8)

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) {
        throw "roaringbitmap smoke test SQL failed for PostgreSQL $PostgreSqlMajor"
    }

    Write-Host "roaringbitmap smoke test passed on PostgreSQL $PostgreSqlMajor (SQL $expectedSqlVersion)."
}
finally {
    if ($started) {
        try { & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null } catch {}
    }
    if (Test-Path -LiteralPath $root) {
        try { Remove-Item -LiteralPath $root -Recurse -Force } catch {}
    }
}
