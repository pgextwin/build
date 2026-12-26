\set ON_ERROR_STOP on
BEGIN;
SET LOCAL statement_timeout = '30s';
CREATE SCHEMA ip4r_rehearsal;
SET LOCAL search_path = ip4r_rehearsal, pg_catalog, pg_temp;
CREATE EXTENSION ip4r WITH SCHEMA ip4r_rehearsal;
DO $$
BEGIN
  IF (SELECT extversion FROM pg_extension WHERE extname='ip4r') IS DISTINCT FROM '2.4' THEN
    RAISE EXCEPTION 'Unexpected SQL extension version';
  END IF;
  IF ip4(4294967295::float8)::text IS DISTINCT FROM '255.255.255.255'
     OR ip4('-1'::bigint)::text IS DISTINCT FROM '255.255.255.255'
     OR '2001:db8::1'::ip6::text IS DISTINCT FROM '2001:db8::1' THEN
    RAISE EXCEPTION 'Address conversion and 32-bit IPv4 boundary failed';
  END IF;
END $$;
CREATE TEMP TABLE v4(id int NOT NULL, span ip4r NOT NULL);
CREATE TEMP TABLE v6(id int NOT NULL, span ip6r NOT NULL);
CREATE TEMP TABLE mixed(id int NOT NULL, span iprange NOT NULL);
INSERT INTO v4 VALUES (1,'192.0.2.0/24'),(2,'192.0.2.128/25'),(3,'203.0.113.0/24');
INSERT INTO v6 VALUES (1,'2001:db8:1::/48'),(2,'2001:db8:1::/64'),(3,'2001:db8:2::/48');
INSERT INTO mixed VALUES (1,'192.0.2.0/24'),(2,'2001:db8:1::/48'),(3,'192.0.2.128/25'),(4,'2001:db8:2::/48');
INSERT INTO v4 SELECT i+100, format('10.%s.%s.0/24',i/256,i%256)::ip4r FROM generate_series(0,1535) AS i;
INSERT INTO v6 SELECT i+100, format('fd00:%s::/48',to_hex(i))::ip6r FROM generate_series(0,1535) AS i;
INSERT INTO mixed SELECT id+10000,span::iprange FROM v4 WHERE id>=100
  UNION ALL SELECT id+20000,span::iprange FROM v6 WHERE id>=100;
CREATE INDEX probe_v4_gist ON v4 USING gist (span);
CREATE INDEX probe_v6_gist ON v6 USING gist (span);
CREATE INDEX probe_mixed_gist ON mixed USING gist (span);
ANALYZE v4;
ANALYZE v6;
ANALYZE mixed;
CREATE FUNCTION assert_gist(q text, expected_idx text, wanted int[]) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
  preferred int[];
  indexed int[];
  plan json;
  matches int;
BEGIN
  PERFORM set_config('enable_seqscan','on',true);
  PERFORM set_config('enable_bitmapscan','off',true);
  PERFORM set_config('enable_indexscan','off',true);
  PERFORM set_config('enable_indexonlyscan','off',true);
  EXECUTE q INTO preferred;
  PERFORM set_config('enable_seqscan','off',true);
  PERFORM set_config('enable_bitmapscan','on',true);
  PERFORM set_config('enable_indexscan','on',true);
  EXECUTE 'EXPLAIN (FORMAT JSON, COSTS OFF) '||q INTO plan;
  WITH RECURSIVE nodes(n) AS (
    SELECT plan::jsonb->0->'Plan'
    UNION ALL SELECT child FROM nodes CROSS JOIN LATERAL jsonb_array_elements(coalesce(n->'Plans','[]'::jsonb)) AS child
  )
  SELECT count(*) INTO matches FROM nodes WHERE n->>'Index Name'=expected_idx AND n ? 'Index Cond';
  IF matches <> 1 THEN RAISE EXCEPTION 'Expected usable GiST index condition %. Actual: %',expected_idx,plan; END IF;
  EXECUTE q INTO indexed;
  IF preferred IS DISTINCT FROM wanted OR indexed IS DISTINCT FROM wanted THEN
    RAISE EXCEPTION 'Wrong results: sequential %, GiST %, expected %',preferred,indexed,wanted;
  END IF;
END $$;
SELECT assert_gist($q$SELECT array(SELECT id FROM v4 WHERE span >>= '192.0.2.255'::ip4r ORDER BY id)$q$,'probe_v4_gist',ARRAY[1,2]);
SELECT assert_gist($q$SELECT array(SELECT id FROM v4 WHERE span && '192.0.2.0/25'::ip4r ORDER BY id)$q$,'probe_v4_gist',ARRAY[1]);
SELECT assert_gist($q$SELECT array(SELECT id FROM v6 WHERE span >>= '2001:db8:1:0:ffff:ffff:ffff:ffff'::ip6r ORDER BY id)$q$,'probe_v6_gist',ARRAY[1,2]);
SELECT assert_gist($q$SELECT array(SELECT id FROM v6 WHERE span && '2001:db8:2::/64'::ip6r ORDER BY id)$q$,'probe_v6_gist',ARRAY[3]);
SELECT assert_gist($q$SELECT array(SELECT id FROM mixed WHERE span >>= '192.0.2.253'::iprange ORDER BY id)$q$,'probe_mixed_gist',ARRAY[1,3]);
SELECT assert_gist($q$SELECT array(SELECT id FROM mixed WHERE span >>= '2001:db8:1::abcd'::iprange ORDER BY id)$q$,'probe_mixed_gist',ARRAY[2]);
SELECT assert_gist($q$SELECT array(SELECT id FROM mixed WHERE span && '198.51.100.0/24'::iprange ORDER BY id)$q$,'probe_mixed_gist',ARRAY[]::int[]);
DO $port$
BEGIN
  IF ip4r_net_mask('203.0.113.9'::ip4, '0.0.0.0'::ip4) IS DISTINCT FROM '0.0.0.0/0'::ip4r THEN
    RAISE EXCEPTION 'IPv4 zero netmask';
  END IF;
  IF ip4r_net_mask('203.0.113.9'::ip4, '128.0.0.0'::ip4) IS DISTINCT FROM '128.0.0.0/1'::ip4r THEN
    RAISE EXCEPTION 'IPv4 high-bit netmask';
  END IF;
  IF ip4r_net_mask('255.255.255.255'::ip4, '255.255.255.255'::ip4) IS DISTINCT FROM '255.255.255.255/32'::ip4r THEN
    RAISE EXCEPTION 'IPv4 all-ones netmask';
  END IF;
  BEGIN
    PERFORM ip4r_net_mask('203.0.113.9'::ip4, '255.0.255.0'::ip4);
    RAISE EXCEPTION 'IPv4 non-contiguous netmask accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  IF ip6r_net_mask('2001:db8:1:2:8000::1234'::ip6, '::'::ip6) IS DISTINCT FROM '::/0'::ip6r
     OR ip6r_net_mask('2001:db8:1:2:8000::1234'::ip6, '8000::'::ip6) IS DISTINCT FROM '::/1'::ip6r THEN
    RAISE EXCEPTION 'IPv6 zero or high-word high-bit netmask';
  END IF;
  IF ip6r_net_mask('2001:db8:1:2:8000::1234'::ip6, 'ffff:ffff:ffff:ffff::'::ip6) IS DISTINCT FROM '2001:db8:1:2::/64'::ip6r
     OR ip6r_net_mask('2001:db8:1:2:8000::1234'::ip6, 'ffff:ffff:ffff:ffff:8000::'::ip6) IS DISTINCT FROM '2001:db8:1:2:8000::/65'::ip6r THEN
    RAISE EXCEPTION 'IPv6 word boundary or low-word high-bit netmask';
  END IF;
  BEGIN
    PERFORM ip6r_net_mask('2001:db8:1:2:8000::1234'::ip6, 'ffff:ffff:0:ffff::'::ip6);
    RAISE EXCEPTION 'IPv6 non-contiguous netmask accepted';
  EXCEPTION WHEN invalid_parameter_value THEN NULL;
  END;
  IF '2001:0:0:1:0:0:2:3'::ip6::text IS DISTINCT FROM '2001::1:0:0:2:3'
     OR '2001:0:0:0:1:0:0:1'::ip6::text IS DISTINCT FROM '2001::1:0:0:1' THEN
    RAISE EXCEPTION 'IPv6 canonical zero-run formatting';
  END IF;
END $port$;
\echo IP4R_POSIX_FFS_SMOKE_OK assertions=8
ROLLBACK;
\echo IP4R_GIST_REGRESSION_OK assertions=7
