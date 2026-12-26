CREATE EXTENSION q3c;
CREATE TEMP TABLE sky_source(id integer NOT NULL, ra double precision NOT NULL, dec double precision NOT NULL);
INSERT INTO sky_source VALUES (1,359.8,0),(2,0.1,0),(3,1.0,0),(4,180.0,0),(5,0.1,89.0);
INSERT INTO sky_source SELECT 100+g,150+(g%100)::float8,-40+(g%20)::float8 FROM generate_series(1,2048) g;
CREATE INDEX sky_source_q3c_idx ON sky_source (q3c_ang2ipix(ra,dec));
ANALYZE sky_source;
DO $q3c$
DECLARE
    sequential integer[];
    indexed integer[];
    plan json;
    occurrences integer;
    test_query text := 'SELECT array(SELECT id FROM sky_source WHERE q3c_radial_query(ra, dec, 0.0::float8, 0.0::float8, 0.5::float8) ORDER BY id)';
    n integer := 0;
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname='q3c') IS DISTINCT FROM '2.0.6' THEN RAISE EXCEPTION 'Q3C SQL version'; END IF;
    n := n+1;
    IF q3c_version() IS NULL OR q3c_version()::text NOT LIKE '2.0.6%' THEN RAISE EXCEPTION 'Q3C native version %', q3c_version(); END IF;
    n := n+1;
    IF abs(q3c_dist(359.8::float8,0::float8,0.1::float8,0::float8)-0.3)>1e-7 THEN RAISE EXCEPTION 'Q3C wraparound sphere distance'; END IF;
    n := n+1;
    IF abs(q3c_dist(0::float8,90::float8,180::float8,90::float8))>1e-7 THEN RAISE EXCEPTION 'Q3C pole distance'; END IF;
    n := n+1;
    IF NOT EXISTS (
        SELECT 1 FROM (SELECT q3c_ipix2ang(q3c_ang2ipix(12.5::float8,20::float8)) AS sky) q
        WHERE abs(sky[1]-12.5)<1e-5 AND abs(sky[2]-20)<1e-5
    ) THEN RAISE EXCEPTION 'Q3C angle/pixel/angle round trip'; END IF;
    n := n+1;
    IF NOT q3c_join(359.8::float8,0::float8,0.1::float8,0::float8,0.5::float8)
       OR q3c_join(359.8::float8,0::float8,1::float8,0::float8,0.5::float8) THEN RAISE EXCEPTION 'Q3C join cone membership'; END IF;
    n := n+1;
    SET LOCAL enable_indexscan=off;
    SET LOCAL enable_indexonlyscan=off;
    SET LOCAL enable_bitmapscan=off;
    EXECUTE test_query INTO sequential;
    IF sequential IS DISTINCT FROM ARRAY[1,2] THEN RAISE EXCEPTION 'Q3C sequential radial result %', sequential; END IF;
    n := n+1;
    SET LOCAL enable_seqscan=off;
    SET LOCAL enable_indexscan=on;
    SET LOCAL enable_bitmapscan=on;
    EXECUTE 'EXPLAIN (COSTS OFF, FORMAT JSON) '||test_query INTO plan;
    WITH RECURSIVE nodes(k) AS (
        SELECT plan::jsonb->0->'Plan'
        UNION ALL SELECT child FROM nodes CROSS JOIN LATERAL jsonb_array_elements(coalesce(k->'Plans','[]'::jsonb)) child
    ) SELECT count(*) INTO occurrences FROM nodes WHERE k->>'Index Name'='sky_source_q3c_idx' AND k ? 'Index Cond';
    IF occurrences<1 THEN RAISE EXCEPTION 'Q3C expression B-tree not used: %',plan; END IF;
    EXECUTE test_query INTO indexed;
    IF indexed IS DISTINCT FROM sequential THEN RAISE EXCEPTION 'Q3C indexed/sequential mismatch % %',indexed,sequential; END IF;
    n := n+1;
    IF n<>8 THEN RAISE EXCEPTION 'Q3C assertion count'; END IF;
END $q3c$;
\pset tuples_only on
\pset format unaligned
SELECT 'Q3C_SKY_INDEX_REGRESSION_OK assertions=8';
