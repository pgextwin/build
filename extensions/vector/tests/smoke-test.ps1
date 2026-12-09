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
    throw 'Untrusted vector SQL version for functional test'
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
$root = Join-Path $temp ('vector-smoke-' + [Guid]::NewGuid().ToString('N'))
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
SET statement_timeout = 60000;

CREATE EXTENSION vector;

DO $chk_ver$
DECLARE
    ext_ver text;
    ext_reloc bool;
    ef_search text;
    probes text;
BEGIN
    SELECT extversion, extrelocatable
      INTO ext_ver, ext_reloc
      FROM pg_extension
     WHERE extname = 'vector';

    IF ext_ver IS DISTINCT FROM '@@EXPECTED_SQL_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong vector extension version: %', ext_ver;
    END IF;
    IF ext_reloc IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Expected vector extension to be relocatable';
    END IF;

    -- Trigger shared library load and check GUCs registered in _PG_init
    PERFORM '[1,2,3]'::vector <-> '[4,5,6]'::vector;

    ef_search := current_setting('hnsw.ef_search');
    probes := current_setting('ivfflat.probes');
    IF ef_search IS DISTINCT FROM '40' THEN
        RAISE EXCEPTION 'Unexpected default hnsw.ef_search: %', ef_search;
    END IF;
    IF probes IS DISTINCT FROM '-1' THEN
        RAISE EXCEPTION 'Unexpected default ivfflat.probes: %', probes;
    END IF;
END $chk_ver$;

-- 1. Core vector / halfvec / sparsevec / bit operators, functions, and aggregates
DO $chk_ops$
DECLARE
    l2 float8;
    cos float8;
    ip float8;
    l1 float8;
    hd float8;
    jd float8;
    dims int;
    norm_v vector;
    sub_v vector;
    bq bit(3);
    hv_l2 float8;
    sv_l2 float8;
    avg_v vector;
    sum_v vector;
BEGIN
    l2 := '[0,0,0]'::vector <-> '[3,4,0]'::vector;
    IF abs(l2 - 5.0) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected L2 distance: %', l2;
    END IF;

    cos := '[1,0,0]'::vector <=> '[0,1,0]'::vector;
    IF abs(cos - 1.0) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected cosine distance: %', cos;
    END IF;

    ip := '[1,2,3]'::vector <#> '[4,5,6]'::vector;
    IF abs(ip - (-32.0)) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected negative inner product: %', ip;
    END IF;

    l1 := '[1,2,3]'::vector <+> '[4,6,3]'::vector;
    IF abs(l1 - 7.0) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected L1 distance: %', l1;
    END IF;

    hd := B'101010' <~> B'110010';
    IF abs(hd - 2.0) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected Hamming distance: %', hd;
    END IF;

    jd := B'1010' <%> B'1100';
    IF abs(jd - (2.0 / 3.0)) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected Jaccard distance: %', jd;
    END IF;

    dims := vector_dims('[1,2,3,4]'::vector);
    IF dims <> 4 THEN
        RAISE EXCEPTION 'Unexpected vector_dims: %', dims;
    END IF;

    norm_v := l2_normalize('[3,4,0]'::vector);
    IF abs((norm_v <-> '[0.6,0.8,0]'::vector)) > 1e-5 THEN
        RAISE EXCEPTION 'Unexpected l2_normalize result: %', norm_v;
    END IF;

    sub_v := subvector('[1,2,3,4,5]'::vector, 2, 3);
    IF sub_v <> '[2,3,4]'::vector THEN
        RAISE EXCEPTION 'Unexpected subvector result: %', sub_v;
    END IF;

    bq := binary_quantize('[1,-2,3]'::vector);
    IF bq <> B'101' THEN
        RAISE EXCEPTION 'Unexpected binary_quantize result: %', bq;
    END IF;

    hv_l2 := '[0,0,0]'::halfvec(3) <-> '[3,4,0]'::halfvec(3);
    IF abs(hv_l2 - 5.0) > 1e-3 THEN
        RAISE EXCEPTION 'Unexpected halfvec L2 distance: %', hv_l2;
    END IF;

    sv_l2 := '{1:3,2:4}/3'::sparsevec(3) <-> '{}/3'::sparsevec(3);
    IF abs(sv_l2 - 5.0) > 1e-6 THEN
        RAISE EXCEPTION 'Unexpected sparsevec L2 distance: %', sv_l2;
    END IF;

    SELECT avg(v), sum(v)
      INTO avg_v, sum_v
      FROM (VALUES ('[1,2,3]'::vector), ('[3,4,5]'::vector)) AS t(v);
    IF avg_v <> '[2,3,4]'::vector OR sum_v <> '[4,6,8]'::vector THEN
        RAISE EXCEPTION 'Unexpected vector aggregate results: avg=%, sum=%', avg_v, sum_v;
    END IF;
END $chk_ops$;

-- 2. HNSW and IVFFlat indexes + index-backed nearest-neighbor scans
CREATE TABLE items (
    id int PRIMARY KEY,
    v vector(3),
    hv halfvec(3),
    sv sparsevec(3),
    b bit(3)
);

INSERT INTO items (id, v, hv, sv, b)
SELECT
    g,
    format('[%s,%s,%s]', g, g * 2, g * 3)::vector(3),
    format('[%s,%s,%s]', g, g * 2, g * 3)::halfvec(3),
    format('{1:%s,2:%s,3:%s}/3', g, g * 2, g * 3)::sparsevec(3),
    (g % 8)::bit(3)
FROM generate_series(1, 100) AS g;

CREATE INDEX items_v_hnsw_idx ON items USING hnsw (v vector_l2_ops);
CREATE INDEX items_hv_hnsw_idx ON items USING hnsw (hv halfvec_cosine_ops);
CREATE INDEX items_sv_hnsw_idx ON items USING hnsw (sv sparsevec_l2_ops);
CREATE INDEX items_b_hnsw_idx ON items USING hnsw (b bit_hamming_ops);
CREATE INDEX items_v_ivf_idx ON items USING ivfflat (v vector_l2_ops) WITH (lists = 4);

ANALYZE items;

DO $chk_idx$
DECLARE
    nearest_hnsw int;
    nearest_hv int;
    nearest_sv int;
    nearest_b int;
    nearest_ivf int;
BEGIN
    SET LOCAL enable_seqscan = off;
    SET LOCAL hnsw.ef_search = 64;
    SET LOCAL ivfflat.probes = 4;

    SELECT id INTO nearest_hnsw FROM items ORDER BY v <-> '[42,84,126]'::vector(3) LIMIT 1;
    IF nearest_hnsw <> 42 THEN
        RAISE EXCEPTION 'Unexpected HNSW vector nearest neighbor: %', nearest_hnsw;
    END IF;

    SELECT id INTO nearest_hv FROM items ORDER BY hv <=> '[1,2,3]'::halfvec(3) LIMIT 1;
    IF nearest_hv IS NULL THEN
        RAISE EXCEPTION 'HNSW halfvec scan returned NULL';
    END IF;

    SELECT id INTO nearest_sv FROM items ORDER BY sv <-> '{1:42,2:84,3:126}/3'::sparsevec(3) LIMIT 1;
    IF nearest_sv <> 42 THEN
        RAISE EXCEPTION 'Unexpected HNSW sparsevec nearest neighbor: %', nearest_sv;
    END IF;

    SELECT id INTO nearest_b FROM items ORDER BY b <~> B'101' LIMIT 1;
    IF (nearest_b % 8) <> 5 THEN
        RAISE EXCEPTION 'Unexpected HNSW bit nearest neighbor: %', nearest_b;
    END IF;

    DROP INDEX items_v_hnsw_idx;
    SELECT id INTO nearest_ivf FROM items ORDER BY v <-> '[42,84,126]'::vector(3) LIMIT 1;
    IF nearest_ivf <> 42 THEN
        RAISE EXCEPTION 'Unexpected IVFFlat vector nearest neighbor: %', nearest_ivf;
    END IF;
END $chk_idx$;

DROP TABLE items;
DROP EXTENSION vector;

DO $chk_drop$
DECLARE
    remaining int;
BEGIN
    SELECT count(*) INTO remaining FROM pg_extension WHERE extname = 'vector';
    IF remaining <> 0 THEN
        RAISE EXCEPTION 'vector extension still present after DROP EXTENSION';
    END IF;
END $chk_drop$;
'@
    $verifyBody = $verifyBody.Replace('@@EXPECTED_SQL_VERSION@@', $expectedSqlVersion)
    [IO.File]::WriteAllText($verifySqlFile, $verifyBody, [Text.UTF8Encoding]::new($false))

    & (Join-Path $bin 'psql.exe') -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $verifySqlFile
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path -LiteralPath $log) {
            Write-Host '--- PostgreSQL server.log ---'
            Get-Content -LiteralPath $log
        }
        throw "vector smoke test SQL failed with exit code $LASTEXITCODE"
    }

    Write-Host "vector $expectedSqlVersion smoke test passed on PostgreSQL $PostgreSqlMajor."
}
finally {
    if ($started) {
        & (Join-Path $bin 'pg_ctl.exe') -D $data -m fast stop | Out-Null
    }
    if (Test-Path -LiteralPath $root) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
}
