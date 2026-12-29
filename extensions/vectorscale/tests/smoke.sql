-- representative vectorscale 0.9.1 functional SQL.
-- Fresh, owned probe cluster only. The whole fixture is rolled back.
BEGIN;
SET LOCAL search_path = public, pg_catalog, pg_temp;
CREATE TEMP TABLE vs_functional_results (id text PRIMARY KEY) ON COMMIT DROP;
CREATE FUNCTION pg_temp.vs_assert(case_id text, ok boolean) RETURNS void
LANGUAGE plpgsql AS $assert$
BEGIN
    IF ok IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'vectorscale functional case failed: %', case_id;
    END IF;
    INSERT INTO pg_temp.vs_functional_results VALUES (case_id);
END;
$assert$;
DO $prerequisite$
DECLARE rejected boolean := false;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname IN ('vector','vectorscale')) THEN
        RAISE EXCEPTION 'expected fresh fixture database';
    END IF;
    BEGIN
        EXECUTE 'CREATE EXTENSION vectorscale WITH SCHEMA public';
    EXCEPTION WHEN undefined_object THEN
        rejected := SQLERRM = 'required extension "vector" is not installed';
    END;
    PERFORM pg_temp.vs_assert('vector-prerequisite-reject',
        rejected AND NOT EXISTS(SELECT 1 FROM pg_extension WHERE extname IN ('vector','vectorscale')));
END;
$prerequisite$;
CREATE EXTENSION vectorscale WITH SCHEMA public CASCADE;
SELECT pg_temp.vs_assert('cascade-vector-version', (SELECT extversion = '1.0.0' FROM pg_extension WHERE extname='vector'));
SELECT pg_temp.vs_assert('vectorscale-version', (SELECT extversion = '0.9.1' FROM pg_extension WHERE extname='vectorscale'));
SELECT pg_temp.vs_assert('diskann-opclasses', (
    SELECT count(DISTINCT opcname) = 3 FROM pg_opclass o JOIN pg_am a ON a.oid=o.opcmethod
    WHERE a.amname='diskann' AND opcname IN ('vector_cosine_ops','vector_l2_ops','vector_ip_ops')));
-- Catalog path availability only, NOT old DLL execution or ALTER EXTENSION.
SELECT pg_temp.vs_assert('upgrade-path-090-to-091', EXISTS(
    SELECT 1 FROM pg_extension_update_paths('vectorscale')
    WHERE source='0.9.0' AND target='0.9.1' AND path='0.9.0--0.9.1'));

CREATE SCHEMA vs_functional;
CREATE TABLE vs_functional.cosine_rows(id integer PRIMARY KEY, embedding vector(3));
-- Empty-then-insert path also present in pinned upstream tests.
CREATE INDEX vs_cosine_idx ON vs_functional.cosine_rows USING diskann(embedding vector_cosine_ops)
    WITH (storage_layout=plain, num_neighbors=20, search_list_size=40);
INSERT INTO vs_functional.cosine_rows VALUES
    (1,'[1,0,0]'),(2,'[0.8,0.6,0]'),(3,'[0.6,0.8,0]'),(4,'[0,0,1]'),(5,'[-1,0,0]');
SET LOCAL enable_seqscan=off;
SET LOCAL enable_bitmapscan=off;
DO $cosine$
DECLARE plan json;
BEGIN
    EXECUTE 'EXPLAIN (FORMAT JSON, COSTS OFF) SELECT id FROM vs_functional.cosine_rows ORDER BY embedding <=> ''[1,0,0]''::vector LIMIT 1' INTO plan;
    PERFORM pg_temp.vs_assert('cosine-index-plan', plan::text LIKE '%"Index Name": "vs_cosine_idx"%');
    PERFORM pg_temp.vs_assert('cosine-nearest', (SELECT id=1 FROM vs_functional.cosine_rows ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 1));
    PERFORM pg_temp.vs_assert('cosine-top3-bounds', (
        SELECT count(*)=3 AND bool_and(distance BETWEEN 0 AND 2)
        FROM (SELECT embedding <=> '[1,0,0]'::vector AS distance
              FROM vs_functional.cosine_rows ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 3) AS top3));
END;
$cosine$;
UPDATE vs_functional.cosine_rows SET embedding='[-1,0,0]' WHERE id=1;
SELECT pg_temp.vs_assert('cosine-update-nearest', (SELECT id=2 FROM vs_functional.cosine_rows ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 1));
DELETE FROM vs_functional.cosine_rows WHERE id=2;
SELECT pg_temp.vs_assert('cosine-delete-nearest', (SELECT id=3 FROM vs_functional.cosine_rows ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 1));
UPDATE vs_functional.cosine_rows SET embedding=NULL WHERE id=1;
SELECT pg_temp.vs_assert('cosine-update-null', (SELECT id=3 FROM vs_functional.cosine_rows ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 1));
SELECT pg_temp.vs_assert('cosine-visible-row-count', (SELECT count(*)=4 AND count(embedding)=3 FROM vs_functional.cosine_rows));

-- Wider 256D L2 fixture exercises the upstream x64 AVX2/FMA-required path on
-- the supported runner without making a claim about unsupported CPUs.
CREATE FUNCTION pg_temp.vs_vec256(x integer) RETURNS vector LANGUAGE sql IMMUTABLE AS $v$
    SELECT ('[' || string_agg(CASE WHEN i=1 THEN x::text ELSE '1' END, ',' ORDER BY i) || ']')::vector
    FROM generate_series(1,256) AS g(i)
$v$;
CREATE TABLE vs_functional.l2_rows(id int PRIMARY KEY, embedding vector(256));
INSERT INTO vs_functional.l2_rows VALUES (1,pg_temp.vs_vec256(1)),(2,pg_temp.vs_vec256(9)),(3,pg_temp.vs_vec256(-9));
CREATE INDEX vs_l2_idx ON vs_functional.l2_rows USING diskann(embedding vector_l2_ops) WITH(storage_layout=plain);
DO $l2$
DECLARE plan json;
BEGIN
    EXECUTE 'EXPLAIN (FORMAT JSON, COSTS OFF) SELECT id FROM vs_functional.l2_rows ORDER BY embedding <-> pg_temp.vs_vec256(1) LIMIT 1' INTO plan;
    PERFORM pg_temp.vs_assert('l2-index-plan', plan::text LIKE '%"Index Name": "vs_l2_idx"%');
    PERFORM pg_temp.vs_assert('l2-256-nearest', (
        SELECT id=1 AND (embedding <-> pg_temp.vs_vec256(1)) < 0.00001
        FROM vs_functional.l2_rows ORDER BY embedding <-> pg_temp.vs_vec256(1) LIMIT 1));
END;
$l2$;
UPDATE vs_functional.l2_rows SET embedding=pg_temp.vs_vec256(40) WHERE id=1;
SELECT pg_temp.vs_assert('l2-update-nearest', (
    SELECT id=2 FROM vs_functional.l2_rows ORDER BY embedding <-> pg_temp.vs_vec256(1) LIMIT 1));

-- Upstream explicitly excludes inner product + plain storage.
CREATE TABLE vs_functional.ip_rows(id int PRIMARY KEY, embedding vector(3));
INSERT INTO vs_functional.ip_rows VALUES (1,'[1,0,0]'),(2,'[3,0,0]'),(3,'[-1,0,0]');
CREATE INDEX vs_ip_idx ON vs_functional.ip_rows USING diskann(embedding vector_ip_ops) WITH(storage_layout=memory_optimized);
DO $ip$
DECLARE plan json;
BEGIN
    EXECUTE 'EXPLAIN (FORMAT JSON, COSTS OFF) SELECT id FROM vs_functional.ip_rows ORDER BY embedding <#> ''[1,0,0]''::vector LIMIT 1' INTO plan;
    PERFORM pg_temp.vs_assert('ip-index-plan', plan::text LIKE '%"Index Name": "vs_ip_idx"%');
    PERFORM pg_temp.vs_assert('ip-nearest', (
        SELECT id=2 FROM vs_functional.ip_rows ORDER BY embedding <#> '[1,0,0]'::vector LIMIT 1));
END;
$ip$;

CREATE TABLE vs_functional.label_rows(id int PRIMARY KEY, embedding vector(3), labels smallint[]);
INSERT INTO vs_functional.label_rows VALUES
    (1,'[1,0,0]',ARRAY[1]::smallint[]),
    (2,'[0.8,0.6,0]',ARRAY[2]::smallint[]),
    (3,'[0,1,0]',ARRAY[2,3]::smallint[]);
CREATE INDEX vs_label_idx ON vs_functional.label_rows USING diskann(embedding vector_cosine_ops, labels);
DO $labels$
DECLARE plan json;
BEGIN
    EXECUTE 'EXPLAIN (FORMAT JSON, COSTS OFF) SELECT id FROM vs_functional.label_rows WHERE labels && ARRAY[2]::smallint[] ORDER BY embedding <=> ''[1,0,0]''::vector LIMIT 1' INTO plan;
    PERFORM pg_temp.vs_assert('labels-index-plan', plan::text LIKE '%"Index Name": "vs_label_idx"%');
    PERFORM pg_temp.vs_assert('labels-nearest', (
        SELECT id=2 AND labels && ARRAY[2]::smallint[]
        FROM vs_functional.label_rows WHERE labels && ARRAY[2]::smallint[]
        ORDER BY embedding <=> '[1,0,0]'::vector LIMIT 1));
END;
$labels$;

SELECT 'FUNCTIONAL_OK:' || id FROM pg_temp.vs_functional_results ORDER BY id;
ROLLBACK;
