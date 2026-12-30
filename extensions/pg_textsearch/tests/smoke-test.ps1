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

if ($PostgreSqlMajor -notin @(17, 18, 19)) {
    throw "Only PG17-19 are supported by pg_textsearch; got $PostgreSqlMajor."
}

$config = Get-Content -LiteralPath (Join-Path $PSScriptRoot '../extension.json') -Raw | ConvertFrom-Json
$expectedVersion = [string]$config.upstream.version
if ($expectedVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$' -or
    [string]$config.upstream.ref -cne "v$expectedVersion") {
    throw 'Untrusted pg_textsearch version for functional test'
}

$bin = Join-Path $PgRoot 'bin'
$pgVersion = (& (Join-Path $bin 'pg_config.exe') --version).Trim()
if ($LASTEXITCODE -ne 0 -or $pgVersion -notmatch ('^PostgreSQL\s+' + $PostgreSqlMajor + '(?:\.|\s)')) {
    throw "Wrong PostgreSQL distribution: $pgVersion"
}

$temp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$root = Join-Path $temp ('pg_textsearch-smoke-' + [Guid]::NewGuid().ToString('N'))
$data = Join-Path $root 'data'
$log = Join-Path $root 'server.log'
$sqlFile = Join-Path $root 'functional.sql'
$started = $false
New-Item -Path $root -ItemType Directory -Force | Out-Null

try {
    & (Join-Path $bin 'initdb.exe') -D $data -U postgres -A trust --encoding=UTF8 --no-locale
    if ($LASTEXITCODE -ne 0) { throw 'initdb failed' }

    $serverOptions = "-p $PgPort -c listen_addresses=127.0.0.1 -c shared_preload_libraries=pg_textsearch"
    & (Join-Path $bin 'pg_ctl.exe') -D $data -l $log -o $serverOptions start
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
CREATE EXTENSION pg_textsearch;
DO $$ BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'pg_textsearch') IS DISTINCT FROM '@@EXPECTED_PG_TEXTSEARCH_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pg_textsearch extension version';
    END IF;
    IF current_setting('pg_textsearch.library_version') IS DISTINCT FROM '@@EXPECTED_PG_TEXTSEARCH_VERSION@@' THEN
        RAISE EXCEPTION 'Wrong pg_textsearch.library_version: %', current_setting('pg_textsearch.library_version');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_am WHERE amname = 'bm25') THEN
        RAISE EXCEPTION 'bm25 access method was not registered';
    END IF;
END $$;

CREATE TABLE public.pgextwin_textsearch_docs (
    id integer PRIMARY KEY,
    content text NOT NULL
);
INSERT INTO public.pgextwin_textsearch_docs (id, content) VALUES
    (1, 'PostgreSQL full text search with BM25 ranking'),
    (2, 'BM25 scoring function for ranked database queries'),
    (3, 'unrelated garden flowers and summer weather');
CREATE INDEX pgextwin_textsearch_idx
    ON public.pgextwin_textsearch_docs
    USING bm25 (content)
    WITH (text_config = 'english');
ANALYZE public.pgextwin_textsearch_docs;

SET enable_seqscan = off;
SET default_text_search_config = 'english';

DO $$
DECLARE
    top_id integer;
    top_score double precision;
    bool_count integer;
    plan_line text;
    plan_text text := '';
BEGIN
    SELECT id, content <@> to_bm25query('PostgreSQL BM25 ranking', 'pgextwin_textsearch_idx')
    INTO top_id, top_score
    FROM public.pgextwin_textsearch_docs
    ORDER BY content <@> to_bm25query('PostgreSQL BM25 ranking', 'pgextwin_textsearch_idx')
    LIMIT 1;

    IF top_id IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected document 1 to rank first, got % (score %)', top_id, top_score;
    END IF;
    IF top_score IS NULL OR top_score >= 0 THEN
        RAISE EXCEPTION 'Expected negative BM25 score, got %', top_score;
    END IF;

    SELECT count(*)
    INTO bool_count
    FROM public.pgextwin_textsearch_docs
    WHERE content @@ to_tsquery('english', 'postgresql & ranking');

    IF bool_count IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected 1 Boolean match, got %', bool_count;
    END IF;

    FOR plan_line IN EXECUTE
        'EXPLAIN (COSTS OFF) SELECT id FROM public.pgextwin_textsearch_docs ORDER BY content <@> to_bm25query(''PostgreSQL BM25 ranking'', ''pgextwin_textsearch_idx'') LIMIT 2'
    LOOP
        plan_text := plan_text || ' ' || plan_line;
    END LOOP;
    IF plan_text NOT LIKE '%Index Scan%' OR plan_text NOT LIKE '%pgextwin_textsearch_idx%' THEN
        RAISE EXCEPTION 'Expected BM25 Index Scan plan, got: %', plan_text;
    END IF;
END $$;

CREATE TABLE public.pgextwin_textsearch_articles (
    id integer PRIMARY KEY,
    title text NOT NULL,
    body text NOT NULL
);
INSERT INTO public.pgextwin_textsearch_articles (id, title, body) VALUES
    (1, 'PostgreSQL search', 'database ranking with BM25'),
    (2, 'Garden notes', 'flowers and summer weather'),
    (3, 'Cooking notes', 'recipes for a summer dinner');
CREATE INDEX pgextwin_textsearch_articles_idx
    ON public.pgextwin_textsearch_articles
    USING bm25 (title, body)
    WITH (text_config = 'english');
ANALYZE public.pgextwin_textsearch_articles;

DO $$
DECLARE
    top_id integer;
    top_score double precision;
BEGIN
    SELECT a.id,
           a <@> bm25_query('pgextwin_textsearch_articles_idx',
                            bm25_field('title', 'postgres search', 2.0),
                            bm25_field('body', 'postgres search'))
    INTO top_id, top_score
    FROM public.pgextwin_textsearch_articles AS a
    ORDER BY a <@> bm25_query('pgextwin_textsearch_articles_idx',
                              bm25_field('title', 'postgres search', 2.0),
                              bm25_field('body', 'postgres search'))
    LIMIT 1;

    IF top_id IS DISTINCT FROM 1 THEN
        RAISE EXCEPTION 'Expected multi-field document 1 to rank first, got % (score %)', top_id, top_score;
    END IF;
    IF top_score IS NULL OR top_score >= 0 THEN
        RAISE EXCEPTION 'Expected negative multi-field BM25 score, got %', top_score;
    END IF;
END $$;

DROP TABLE public.pgextwin_textsearch_articles;

DROP TABLE public.pgextwin_textsearch_docs;
DROP EXTENSION pg_textsearch;
'@
    $sqlBody.Replace('@@EXPECTED_PG_TEXTSEARCH_VERSION@@', $expectedVersion) |
        Set-Content -Path $sqlFile -Encoding utf8

    & (Join-Path $bin 'psql.exe') -X -w -h 127.0.0.1 -p $PgPort -U postgres -d postgres -v ON_ERROR_STOP=1 -f $sqlFile
    if ($LASTEXITCODE -ne 0) { throw 'pg_textsearch functional BM25 test failed' }
    Write-Host "PASS: PG$PostgreSqlMajor pg_textsearch $expectedVersion CREATE EXTENSION, BM25 index ranking, Boolean filtering, EXPLAIN Index Scan, and multi-field bm25_query ranking"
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
