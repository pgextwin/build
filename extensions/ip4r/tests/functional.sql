CREATE EXTENSION ip4r;
CREATE TABLE ranges (r iprange);
INSERT INTO ranges VALUES ('10.5.0.0/16'), ('2001:db8::/32'), ('192.0.2.0/24');
CREATE INDEX ranges_gist ON ranges USING gist (r);
SET enable_seqscan = off;
DO $$
DECLARE line text; plan text := '';
BEGIN
  IF (SELECT extversion FROM pg_extension WHERE extname='ip4r') IS DISTINCT FROM '2.4'
    OR ('192.0.2.42'::ip4)::text <> '192.0.2.42'
    OR ('2001:0db8:0000::0042'::ip6)::text <> '2001:db8::42'
    OR (SELECT count(*) FROM ranges WHERE r >>= '10.5.7.9'::iprange) <> 1
    OR (SELECT count(*) FROM ranges WHERE r >>= '2001:db8::42'::iprange) <> 1
    OR (SELECT count(*) FROM ranges WHERE r >>= '198.51.100.42'::iprange) <> 0 THEN
      RAISE EXCEPTION 'ip4r I/O or containment mismatch';
  END IF;
  FOR line IN EXPLAIN (COSTS OFF) SELECT r FROM ranges WHERE r >>= '10.5.7.9'::iprange LOOP
    plan := plan || line || E'\n';
  END LOOP;
  IF plan NOT LIKE '%ranges_gist%' OR plan NOT LIKE '%Index Cond:%' THEN
    RAISE EXCEPTION 'Expected GiST index condition: %', plan;
  END IF;
  RAISE NOTICE '%', plan;
END
$$;
